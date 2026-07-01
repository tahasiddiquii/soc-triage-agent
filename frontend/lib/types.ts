export type Verdict = "true_positive" | "false_positive" | "escalate";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type ActionStatus = "proposed" | "approved" | "rejected" | "executed";

export interface Alert {
  id: string;
  source: string;
  title: string;
  description: string;
  host?: string | null;
  user?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  process?: string | null;
  domain?: string | null;
}

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
}

export interface IocVerdict {
  ioc: { value: string; type: string };
  malicious: boolean;
  score: number;
  note: string;
}

export interface ContainmentAction {
  id: string;
  kind: string;
  target: string;
  rationale: string;
  reversible: boolean;
  status: ActionStatus;
  approved_by?: string | null;
}

export interface Step {
  agent: string;
  summary: string;
}

export interface Investigation {
  alert_id: string;
  verdict: Verdict;
  severity: Severity;
  confidence: number;
  techniques: MitreTechnique[];
  enrichment: {
    ioc_verdicts: IocVerdict[];
    asset?: { host: string; criticality: Severity; internet_facing: boolean; tags: string[] } | null;
    similar_incidents: string[];
  };
  proposed_actions: ContainmentAction[];
  needs_review: boolean;
  summary: string;
  trace: { provider: string; model: string; steps: Step[]; cost_usd: number };
}
