"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import type { ContainmentAction, Investigation } from "@/lib/types";
import { approveAction, executeAction, investigate } from "@/lib/api";
import { SeverityBadge, StatusBadge, VerdictBadge } from "@/components/badges";

export default function InvestigationPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const [inv, setInv] = useState<Investigation | null>(null);
  const [loading, setLoading] = useState(true);
  const [actions, setActions] = useState<ContainmentAction[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setLoading(true);
    investigate(id).then((result) => {
      if (!live) return;
      setInv(result);
      setActions(result?.proposed_actions ?? []);
      setLoading(false);
    });
    return () => {
      live = false;
    };
  }, [id]);

  function patch(actionId: string, next: Partial<ContainmentAction>) {
    setActions((prev) => prev.map((a) => (a.id === actionId ? { ...a, ...next } : a)));
  }

  async function onApprove(a: ContainmentAction) {
    const ok = await approveAction(a.id, true);
    if (ok) {
      patch(a.id, { status: "approved", approved_by: "approver:console" });
      setNotice(null);
    } else {
      setNotice("Approval failed — is the backend running?");
    }
  }

  async function onExecute(a: ContainmentAction) {
    const res = await executeAction(a.id);
    if (res.ok) {
      patch(a.id, { status: "executed" });
      setNotice(null);
    } else {
      setNotice(`Blocked: ${res.detail}`);
    }
  }

  return (
    <main>
      <Link href="/" className="text-sm text-slate-400 hover:text-white">
        ← queue
      </Link>

      {loading && <p className="mt-6 text-slate-400">Running the triage pipeline…</p>}

      {!loading && !inv && (
        <div className="card mt-6">
          <p className="text-slate-300">
            Live triage needs the backend. Start it with <code className="text-sky-300">soc serve</code> (or
            <code className="text-sky-300"> docker compose up</code>), then reload.
          </p>
        </div>
      )}

      {inv && (
        <div className="mt-4 space-y-5">
          <div className="card">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs text-slate-500">{inv.alert_id}</span>
              <VerdictBadge verdict={inv.verdict} />
              <SeverityBadge severity={inv.severity} />
              <span className="pill bg-slate-800 text-slate-400">confidence {(inv.confidence * 100).toFixed(0)}%</span>
              {inv.needs_review && <span className="pill bg-amber-950 text-amber-300 border border-amber-900">human review</span>}
            </div>
            <p className="mt-3 text-slate-200">{inv.summary}</p>
            <p className="mt-2 text-xs text-slate-500">
              {inv.trace.provider} · {inv.trace.model} · ${inv.trace.cost_usd.toFixed(5)}
            </p>
          </div>

          <div className="grid gap-5 md:grid-cols-2">
            <div className="card">
              <h3 className="mb-3 text-sm font-semibold text-white">MITRE ATT&amp;CK</h3>
              {inv.techniques.length === 0 && <p className="text-sm text-slate-500">none mapped</p>}
              <ul className="space-y-1 text-sm">
                {inv.techniques.map((t) => (
                  <li key={t.id} className="flex items-center gap-2">
                    <span className="font-mono text-sky-300">{t.id}</span>
                    <span className="text-slate-300">{t.name}</span>
                    <span className="text-slate-500">· {t.tactic}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="card">
              <h3 className="mb-3 text-sm font-semibold text-white">Enrichment</h3>
              <ul className="space-y-1 text-sm">
                {inv.enrichment.ioc_verdicts.map((v) => (
                  <li key={v.ioc.value} className="flex items-center gap-2">
                    <span className={v.malicious ? "text-red-300" : "text-slate-400"}>{v.ioc.value}</span>
                    <span className="text-slate-500">{v.ioc.type} · {v.score}/100 {v.malicious ? "malicious" : ""}</span>
                  </li>
                ))}
                {inv.enrichment.asset && (
                  <li className="text-slate-400">
                    asset {inv.enrichment.asset.host} · {inv.enrichment.asset.criticality}
                    {inv.enrichment.asset.internet_facing ? " · internet-facing" : ""}
                  </li>
                )}
                {inv.enrichment.similar_incidents.length > 0 && (
                  <li className="text-slate-500">similar: {inv.enrichment.similar_incidents.join(", ")}</li>
                )}
              </ul>
            </div>
          </div>

          <div className="card">
            <h3 className="mb-1 text-sm font-semibold text-white">Proposed containment</h3>
            <p className="mb-4 text-xs text-slate-500">
              Nothing here executes until a human approves it. Try executing before approving.
            </p>
            {notice && <p className="mb-3 rounded-lg border border-amber-900 bg-amber-950 px-3 py-2 text-sm text-amber-300">{notice}</p>}
            {actions.length === 0 && <p className="text-sm text-slate-500">No containment — routed to a human.</p>}
            <ul className="space-y-3">
              {actions.map((a) => (
                <li key={a.id} className="rounded-lg border border-edge bg-ink p-4">
                  <div className="flex items-center justify-between">
                    <span className="font-medium text-white">
                      {a.kind.replace(/_/g, " ")} <span className="text-slate-400">→ {a.target}</span>
                    </span>
                    <StatusBadge status={a.status} />
                  </div>
                  <p className="mt-1 text-sm text-slate-400">{a.rationale}</p>
                  <div className="mt-3 flex gap-2">
                    <button
                      onClick={() => onApprove(a)}
                      disabled={a.status !== "proposed"}
                      className="rounded-md bg-sky-700 px-3 py-1.5 text-sm text-white disabled:opacity-40"
                    >
                      Approve
                    </button>
                    <button
                      onClick={() => onExecute(a)}
                      disabled={a.status === "executed" || a.status === "rejected"}
                      className="rounded-md border border-edge px-3 py-1.5 text-sm text-slate-200 disabled:opacity-40"
                    >
                      Execute
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </main>
  );
}
