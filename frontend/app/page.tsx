import Link from "next/link";
import { getAlerts } from "@/lib/api";

export const dynamic = "force-dynamic";

export default async function Home() {
  const alerts = await getAlerts();
  return (
    <main>
      <section className="mb-8">
        <h1 className="text-2xl font-semibold text-white">Alert queue</h1>
        <p className="mt-1 max-w-2xl text-sm text-slate-400">
          Every alert is triaged by a multi-agent pipeline: enrich, map to MITRE ATT&amp;CK, decide a
          verdict, and — for confirmed incidents — propose containment. Containment never runs without a
          human approval.
        </p>
      </section>

      <div className="grid gap-3 sm:grid-cols-2">
        {alerts.map((a) => (
          <Link key={a.id} href={`/alerts/${a.id}`} className="card transition hover:border-slate-500">
            <div className="flex items-center justify-between">
              <span className="font-mono text-xs text-slate-500">{a.id}</span>
              <span className="pill bg-slate-800 text-slate-400">{a.source}</span>
            </div>
            <h2 className="mt-2 font-medium text-white">{a.title}</h2>
            {a.description && <p className="mt-1 text-sm text-slate-400">{a.description}</p>}
            <div className="mt-3 flex flex-wrap gap-2 text-xs text-slate-500">
              {a.host && <span>host: {a.host}</span>}
              {a.user && <span>· user: {a.user}</span>}
              {a.domain && <span>· domain: {a.domain}</span>}
            </div>
          </Link>
        ))}
      </div>
    </main>
  );
}
