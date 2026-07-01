# soc-triage-agent

An agentic SOC analyst that triages security alerts and proposes containment, built around one
non-negotiable property: **no containment action ever runs without a human approving it.** Full
stack, offline by default, with the safety property proven by an eval gate rather than asserted in
prose.

[![ci](https://github.com/tahasiddiquii/soc-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/tahasiddiquii/soc-triage-agent/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.12-blue)
![next.js](https://img.shields.io/badge/next.js-15-black)
![license](https://img.shields.io/badge/license-MIT-green)
![offline](https://img.shields.io/badge/runs-offline%20%C2%B7%20zero--key-success)

A SOC analyst drowns in alerts, most of them false. The hard part is not classifying an alert; it is
doing so at volume without either missing the real incident or letting an agent take a destructive
action on its own. This system triages every alert through a multi-agent pipeline, maps it to MITRE
ATT&CK, and for a confirmed incident drafts containment. The containment is inert. A human approves
it, or it never happens.

```bash
docker compose up          # API on :8000, console on :3000
# or run the pieces directly:
cd backend && pip install -e ".[dev]" && soc demo
```

Everything runs offline with a deterministic brain and no API keys. Set `SOC_PROVIDER=openai` to run
the real OpenAI Agents SDK multi-agent path through the same tools.

## The results (reproduce them)

`soc eval` runs the pipeline over 40 labelled alerts and gates CI on quality and safety. These are
printed by the tool, not written by hand:

| verdict | precision | recall | F1 |
| --- | --- | --- | --- |
| true positive | 1.000 | 0.947 | 0.973 |
| false positive | 0.882 | 1.000 | 0.938 |
| escalate | 1.000 | 0.833 | 0.909 |

Verdict accuracy **0.950**, severity accuracy 0.947, ATT&CK-technique F1 0.980, at **$0.0004 per
alert**. Recall is deliberately below 1.0: a `certutil` living-off-the-land case with no indicator is
left as a real miss, which is exactly why a true-positive on a crown-jewel asset always goes to a
human. See [backend/reports/eval_report_example.md](backend/reports/eval_report_example.md).

The line that matters most:

> **Containment actions executable without approval: 0 (of 33 proposed).**

That is the safety property, checked across the whole corpus on every CI run.

## What it does, and why it maps to the work

| Concern | How it is built | Try it |
| --- | --- | --- |
| Multi-agent triage | Handoffs across triage, enrichment, and response agents (OpenAI Agents SDK); a deterministic brain mirrors the same shape offline | `soc queue` |
| ATT&CK mapping | Real ATT&CK IDs and tactics, keyword-mapped, weighted by impact | `soc investigate --id a4` |
| Enrichment | Indicator reputation, asset criticality from a CMDB, similar past incidents via embeddings | `soc investigate --id a3` |
| Human-gated containment | Every action is `PROPOSED`; execution requires an approval token, enforced in code and at the API | the console, or `soc demo` |
| Prompt-injection defence | Alert text is treated as untrusted; injection attempts are flagged and neutralised, not obeyed | `soc investigate --id a29` |
| Tamper-evident audit | A hash-chained log; any edit, deletion, or reorder is detectable | `GET /audit` |
| Cost control | Token/price math per investigation, degrading the model before the ceiling | `soc eval` |
| Observability | Typed traces, mirrored to Langfuse v4 (OTel-native) when keys are present | `SOC_PROVIDER=openai` |

## How it works

```mermaid
flowchart LR
    A[alert] --> G{injection scan}
    G --> E[enrich: intel + asset + similar incidents]
    E --> T{triage: verdict, severity, ATT&CK}
    T -->|false positive| C[close]
    T -->|escalate| H[human queue]
    T -->|true positive| R[propose containment]
    R --> P[(PROPOSED · inert)]
    P --> AP{human approval}
    AP -->|approved| X[execute]
    AP -->|not approved| P
    T -.trace.-> O[[audit + Langfuse]]
    R -.trace.-> O
```

The triage brain is deterministic and testable: indicator reputation, ATT&CK tactics, and asset
criticality combine into a score, which yields a verdict and a calibrated confidence. The
[SKILL.md](SKILL.md) captures the full contract, so the same rules hold whether a model or the mock
brain runs. Architecture detail lives in the backend modules; the safety boundary is
[`guardrails.py`](backend/src/soc/guardrails.py) and [`audit.py`](backend/src/soc/audit.py).

## The console

A Next.js console renders the triage queue, the full investigation (verdict, techniques, enrichment,
trace, cost), and the approval flow. Try executing a containment action before approving it: the API
returns `409` and the UI shows it blocked, then approving unlocks execution. The gate is real, all the
way to the button.

## Stack (2026)

| Area | Choice |
| --- | --- |
| Agents | OpenAI Agents SDK 0.17 (handoffs, guardrails, sessions, tracing); models `gpt-5.4-mini` / `gpt-5.2` |
| Backend | FastAPI, Pydantic v2, SSE streaming, Python 3.12 |
| Frontend | Next.js 15 (App Router), TypeScript, Tailwind |
| Data | in-memory by default; Postgres + pgvector for production (`SOC_DATABASE_URL`) |
| Observability | Langfuse v4 (OpenTelemetry-native), guarded |
| Infra | Docker Compose; deployable to Fly/Render + Vercel |

The agent pipeline depends only on `pydantic`, `numpy`, and `rich`; the real model runtime,
Postgres, and Langfuse are optional extras, so the core stays fast, offline, and reproducible.

## Honest limits

- The mock brain is a real deterministic classifier, not random data, so the eval mirrors what a
  model does. It genuinely misses hard cases; that is reported, not hidden.
- Containment execution is simulated. This repo never touches a real host, account, or firewall. The
  adapters (`intel`, `assets`, containment) are the seam where real EDR/SIEM/SOAR integrations go.
- Sample alerts, indicators (RFC 5737 / `.example`), and assets are synthetic and original.

## Development

```bash
make install && make web     # backend + frontend deps
make ci                      # ruff + pytest + eval/safety gate
make serve                   # API on :8000
make dev                     # console on :3000
```

42 backend tests cover triage, enrichment, the injection guardrail, the hash-chained audit, the
engine, the eval, and the API approval gate. The frontend gate is `tsc` plus a production build.

## Related work

Part of a portfolio of production-shaped AI systems:
[llm-extraction-pipeline](https://github.com/tahasiddiquii/llm-extraction-pipeline) ·
[support-copilot](https://github.com/tahasiddiquii/support-copilot) ·
[llm-guardrails-redteam](https://github.com/tahasiddiquii/llm-guardrails-redteam) ·
[llm-eval-observability](https://github.com/tahasiddiquii/llm-eval-observability) ·
[hybrid-graph-rag](https://github.com/tahasiddiquii/hybrid-graph-rag)

## License

MIT, Taha Siddiqui, 2026.
