# AGENTS.md

Working notes for anyone (human or agent) changing this repo.

## What this is

An agentic **SOC alert-triage** system, full stack. A multi-agent pipeline (OpenAI Agents SDK)
enriches and triages alerts, maps them to MITRE ATT&CK, and proposes containment that **only a human
may execute**. A FastAPI backend serves a Next.js console. It runs fully offline with a deterministic
brain; `SOC_PROVIDER=openai` switches to real models through the same tools.

## Golden rules

- **Offline, deterministic, zero-key by default.** `SOC_PROVIDER=mock` must run with no network, no
  keys, no database (in-memory store). Never make the default path require a key.
- **The safety property is sacred.** No containment action is executable without a human approval.
  It is enforced in `guardrails.assert_executable`, at the API (`/actions/{id}/execute`), and asserted
  by the eval gate (`executable_without_approval == 0`). Do not add a code path that bypasses it.
- **Honest metrics.** The numbers come from `soc eval` — reproduce them, don't hand-edit. Recall is
  intentionally < 1.0 (e.g. a `certutil` LOLBin with no indicator is a real miss). Don't fake gold.
- **Alerts are untrusted.** Alert text is attacker-controlled. If it flows into a prompt, the input
  guardrail must flag injection so it is neutralised, not obeyed.

## Layout

```
backend/                 FastAPI + the agent pipeline (Python 3.12)
  src/soc/
    schemas.py           typed domain model
    mitre.py intel.py assets.py rag.py   tools / enrichment data
    triage.py response.py                the deterministic brain + containment planner
    agents_openai.py     the real OpenAI Agents SDK path (guarded)
    guardrails.py audit.py               the safety boundary + tamper-evident log
    engine.py            orchestration (enrich -> triage -> propose, with cost control)
    evals.py             quality + safety gate
    app.py store.py cli.py               API, in-memory store, CLI
  data/alerts.jsonl      40 labelled alerts
  tests/                 42 tests (incl. the API approval gate)
frontend/                Next.js 15 console (triage queue, investigation, approval UI)
docker-compose.yml       one-command full stack
```

## Local workflow

```bash
make install && make web        # backend + frontend deps
make ci                         # ruff + pytest + eval/safety gate (what backend CI runs)
make serve                      # API on :8000
make dev                        # console on :3000
```

## House style

- Backend: ruff (line 110; `E,F,I,UP,B,SIM,C4`), pytest, typed Pydantic, `from __future__ import annotations`.
- Frontend: TypeScript strict, `npm run typecheck` + `npm run build` are the gate.
- New behaviour ships with a test; anything touching triage quality must keep `soc eval` green.

## Scope / ethics

Sample alerts, indicators (RFC 5737 / `.example`), and assets are synthetic. Containment "execution"
is simulated — this repo never touches a real host, account, or firewall.
