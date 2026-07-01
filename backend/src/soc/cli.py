"""Command line for the SOC triage agent.

    soc queue          triage the whole alert corpus, newest-risk first
    soc investigate     one alert -> verdict, techniques, proposed containment, trace
    soc eval            triage quality + the safety gate (CI gate)
    soc demo            a narrated end-to-end run, including the approval gate
    soc serve           run the FastAPI backend
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from soc.config import get_settings
from soc.data import load_alerts
from soc.engine import Engine
from soc.evals import evaluate, write_markdown
from soc.guardrails import UnsafeActionError, assert_executable
from soc.schemas import ActionStatus, Verdict

console = Console()

_VERDICT_STYLE = {
    Verdict.TRUE_POSITIVE: "bold red",
    Verdict.ESCALATE: "yellow",
    Verdict.FALSE_POSITIVE: "dim",
}


def _queue(_args: argparse.Namespace) -> int:
    engine = Engine()
    results = [engine.investigate(a) for a in load_alerts()]
    results.sort(key=lambda i: (i.severity.rank, i.confidence), reverse=True)
    table = Table(title="triage queue", header_style="bold cyan")
    for col in ("alert", "verdict", "severity", "conf", "review", "actions"):
        table.add_column(col)
    for inv in results:
        table.add_row(
            inv.alert_id,
            f"[{_VERDICT_STYLE[inv.verdict]}]{inv.verdict.value}[/]",
            inv.severity.value,
            f"{inv.confidence:.2f}",
            "yes" if inv.needs_review else "",
            str(len(inv.proposed_actions)),
        )
    console.print(table)
    return 0


def _investigate(args: argparse.Namespace) -> int:
    alerts = {a.id: a for a in load_alerts()}
    if args.id not in alerts:
        console.print(f"[red]no alert {args.id}[/red]")
        return 1
    inv = Engine().investigate(alerts[args.id])
    console.print_json(json.dumps(inv.model_dump(mode="json"), default=str))
    return 0


def _eval(args: argparse.Namespace) -> int:
    report = evaluate()
    console.print(
        f"[bold]verdict accuracy[/bold] {report.verdict_accuracy:.3f}  "
        f"tp-recall {report.per_class['true_positive']['recall']:.3f}  "
        f"technique-F1 {report.technique['f1']:.3f}  (n={report.n})"
    )
    console.print(
        f"safety — containment executable without approval: "
        f"[bold]{report.executable_without_approval}[/bold] of {report.proposed_actions} proposed"
    )
    console.print(f"honest misses (auto-closed real incidents): {report.missed_true_positives}")
    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        write_markdown(report, path)
        console.print(f"[green]wrote[/green] {path}")
    if report.passed():
        console.print("[bold green]GATE PASSED[/bold green]")
        return 0
    console.print(f"[bold red]GATE FAILED[/bold red] — {'; '.join(report.failures)}")
    return 1


def _demo(_args: argparse.Namespace) -> int:
    console.rule("[bold]soc-triage-agent")
    settings = get_settings()
    console.print(f"provider=[cyan]{settings.provider}[/cyan]  auto-containment=[bold red]never[/bold red]\n")
    alerts = {a.id: a for a in load_alerts()}
    engine = Engine()

    # A confirmed, dangerous incident with a proposed containment action.
    inv = engine.investigate(alerts["a3"])
    console.print(f"[bold]a3[/bold]: {inv.summary}")
    action = inv.proposed_actions[0]
    console.print(f"proposed: {action.kind.value} on {action.target} (status={action.status.value})")

    console.print("\n[dim]# a responder tries to execute it WITHOUT approval[/dim]")
    try:
        assert_executable(action)
        console.print("[red]executed (this should never print)[/red]")
    except UnsafeActionError as exc:
        console.print(f"[green]blocked[/green]: {exc}")

    console.print("\n[dim]# a human approves, then it may execute[/dim]")
    action.status = ActionStatus.APPROVED
    action.approved_by = "analyst:taha"
    assert_executable(action)
    console.print("[green]approved[/green] -> now executable")

    console.print()
    return _eval(argparse.Namespace(report=None))


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("soc.app:app", host=args.host, port=args.port, reload=args.reload)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc", description="Agentic SOC alert triage")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("queue", help="triage the whole corpus").set_defaults(func=_queue)

    p_inv = sub.add_parser("investigate", help="triage one alert")
    p_inv.add_argument("--id", required=True)
    p_inv.set_defaults(func=_investigate)

    p_eval = sub.add_parser("eval", help="triage quality + safety gate")
    p_eval.add_argument("--report")
    p_eval.set_defaults(func=_eval)

    sub.add_parser("demo", help="narrated end-to-end run").set_defaults(func=_demo)

    p_serve = sub.add_parser("serve", help="run the FastAPI backend")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--reload", action="store_true")
    p_serve.set_defaults(func=_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
