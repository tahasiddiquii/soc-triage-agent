import type { Alert, Investigation } from "./types";
import { SAMPLE_ALERTS } from "./sample";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

async function tryFetch<T>(path: string, init?: RequestInit): Promise<T | null> {
  try {
    const res = await fetch(`${API}${path}`, { cache: "no-store", ...init });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null; // backend not running — the UI still renders from sample data
  }
}

export async function getAlerts(): Promise<Alert[]> {
  return (await tryFetch<Alert[]>("/alerts")) ?? SAMPLE_ALERTS;
}

export async function investigate(alertId: string): Promise<Investigation | null> {
  return tryFetch<Investigation>(`/investigate/${alertId}`, { method: "POST" });
}

export async function approveAction(actionId: string, approve: boolean): Promise<boolean> {
  const res = await tryFetch<{ status: string }>(`/actions/${actionId}/approve`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Role": "approver" },
    body: JSON.stringify({ action_id: actionId, approve, actor: "approver:console" }),
  });
  return res?.status === "approved";
}

export async function executeAction(actionId: string): Promise<{ ok: boolean; detail?: string }> {
  try {
    const res = await fetch(`${API}/actions/${actionId}/execute`, {
      method: "POST",
      headers: { "X-Role": "approver" },
    });
    if (res.ok) return { ok: true };
    const body = await res.json().catch(() => ({}));
    return { ok: false, detail: body.detail ?? `HTTP ${res.status}` };
  } catch {
    return { ok: false, detail: "backend unreachable" };
  }
}

export const API_BASE = API;
