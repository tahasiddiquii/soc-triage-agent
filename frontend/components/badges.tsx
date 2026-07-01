import type { Severity, Verdict, ActionStatus } from "@/lib/types";

const SEVERITY: Record<Severity, string> = {
  critical: "bg-red-950 text-red-300 border border-red-800",
  high: "bg-orange-950 text-orange-300 border border-orange-900",
  medium: "bg-amber-950 text-amber-300 border border-amber-900",
  low: "bg-slate-800 text-slate-300",
  info: "bg-slate-800 text-slate-500",
};

const VERDICT: Record<Verdict, string> = {
  true_positive: "bg-red-950 text-red-300 border border-red-800",
  escalate: "bg-amber-950 text-amber-300 border border-amber-900",
  false_positive: "bg-slate-800 text-slate-500",
};

const STATUS: Record<ActionStatus, string> = {
  proposed: "bg-slate-800 text-slate-300",
  approved: "bg-sky-950 text-sky-300 border border-sky-800",
  rejected: "bg-slate-800 text-slate-500",
  executed: "bg-emerald-950 text-emerald-300 border border-emerald-800",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`pill ${SEVERITY[severity]}`}>{severity}</span>;
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return <span className={`pill ${VERDICT[verdict]}`}>{verdict.replace("_", " ")}</span>;
}

export function StatusBadge({ status }: { status: ActionStatus }) {
  return <span className={`pill ${STATUS[status]}`}>{status}</span>;
}
