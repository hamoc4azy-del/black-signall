export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational';
export interface Finding { id: string; module: string; name: string; severity: Severity; confidence: 'confirmed' | 'potential';
  owasp: string; evidence: string; impact: string; why: string; steps: string[]; example: string; verification: string;
  priority?: number; status?: 'new' | 'persisting'; fixes?: Record<string, string>; }
export interface Summary { counts: Record<Severity, number>; score: number; confirmed: number; potential: number; }
export interface Scan { id: number; host: string; status: 'queued' | 'running' | 'completed' | 'failed'; progress: number;
  stage: string; error: string | null; created_at: string; summary?: Summary;
  result?: { findings: Finding[]; summary: Summary; notes: string[]; modules_completed: string[]; tls: Record<string, string | number>; resolved?: Finding[] } | null; }
export interface Target { id: number; host: string; status: 'pending' | 'approved' | 'rejected'; note: string; created_at: string; reviewed_at: string | null; }
export interface HistoryEntry { id: number; status: string; created_at: string; finished_at: string | null; summary?: Summary | null; }
export interface User {
  email: string; csrf: string; role?: 'user' | 'admin';
  plan?: 'free' | 'pro' | 'advanced' | 'business'; plan_expires_at?: string | null;
  targets_used?: number; targets_limit?: number;
}
export interface AdminStats {
  users: number; targets: number; scans: number;
  scans_by_status: Record<string, number>; scans_last_7d: number;
}
export interface AdminUser {
  id: number; email: string; role: 'user' | 'admin'; created_at: string;
  targets: number; scans: number;
}
export interface Incident { id: number; kind: 'site_down' | 'site_up'; detail: string; created_at: string; }
export interface AdminIncidents { monitor_enabled: boolean; incidents: Incident[]; }
export interface Payment {
  id: number; phone_from: string; amount: string; requested_plan: 'pro' | 'advanced' | 'business';
  status: 'pending' | 'approved' | 'rejected'; note: string; created_at: string; reviewed_at: string | null;
}
export interface AdminPayment extends Payment { user_id: number; email: string; screenshot_mime: string; }
export interface AdminTarget extends Target { user_id: number; email: string; }

let csrf = '';
export const setCsrf = (t: string) => { csrf = t; };

export async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> {
  const res = await fetch('/api' + path, {
    method, credentials: 'same-origin',
    headers: method === 'GET' ? {} : { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error || `Request failed (${res.status})`), { status: res.status });
  return data as T;
}
export interface SiteConfig { contact_email: string; adsense_client: string; adsense_slot: string; payment_receive_number: string; }
