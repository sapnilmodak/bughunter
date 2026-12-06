'use client';

import { ReactNode } from 'react';
import { Badge } from '@/components/features/platform-audit/shared';
import { btn, btnDanger, errMsg, inputCls } from '@/components/features/campaigns/common';
import { Field, Pager, ReasonAction, Table } from '@/components/features/redteam-ops/ui';

export { btn, btnDanger, errMsg, inputCls, Field, Pager, ReasonAction, Table };

const G = 'text-emerald-700 dark:text-emerald-300 border-emerald-400/40', A = 'text-amber-700 dark:text-amber-300 border-amber-400/40', R = 'text-red-700 dark:text-red-300 border-red-400/40', C = 'text-cyan-700 dark:text-cyan-300 border-cyan-400/40', S = 'text-slate-300 border-slate-400/40';
export const TONE: Record<string, string> = {
  active: G, approved: G, trusted: G, verified: G, ok: G, SATISFIED: G, VALIDATED: G, completed: G, validated: G, success: G, verified_non_destructive: G, prerequisites_satisfied: G,
  registered: C, reviewed: C, draft: C, submitted: A, UNKNOWN: A, CONDITIONAL: A, INCONCLUSIVE: A, potentially_vulnerable: A, inconclusive: A, PRECONDITION_FAILED: A, pending: A,
  low: G, medium: A, high: R, critical: R,
  UNSATISFIED: R, BLOCKED_BY_POLICY: R, EXECUTION_FAILED: R, rejected: R, revoked: R, failed: R, failure: R, denied: R, invalid: R,
  NOT_REPRODUCED: S, NOT_EVALUATED: S, CANCELLED: S, cancelled: S, inactive: S, deprecated: S, superseded: S, not_reproduced: S, not_applicable: S,
};
export const St = ({ v }: { v?: string | null }) => (v ? <Badge tone={TONE[v]}>{v.replace(/_/g, ' ').toLowerCase()}</Badge> : <span className="text-text-secondary">-</span>);

/** Prerequisite outcomes with their explanation. UNKNOWN / CONDITIONAL are shown as such, never as a pass. */
export function PreList({ a }: { a?: { overall: string; can_proceed: boolean; items: { type?: string; kind?: string; outcome: string; explanation: string; source?: string }[]; note: string } | null }) {
  if (!a) return <p className="text-xs text-text-secondary">No prerequisite analysis stored.</p>;
  return (
    <div className="text-sm">
      <p>Overall <St v={a.overall} /> {a.can_proceed ? 'can proceed' : <span className="text-red-700 dark:text-red-300">cannot proceed</span>}</p>
      <ul className="mt-1 space-y-1">{a.items.map((i, n) => <li key={n}><St v={i.outcome} /> <span className="text-xs">{i.type ?? i.kind}{i.source ? ` (${i.source})` : ''}: {i.explanation}</span></li>)}</ul>
      <p className="mt-2 text-xs text-text-secondary">{a.note}</p>
    </div>
  );
}

export function Json({ v }: { v: unknown }) {
  return <pre className="max-h-72 overflow-auto rounded border border-veil/15 p-2 text-xs">{JSON.stringify(v, null, 2)}</pre>;
}

export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <aside role="dialog" aria-label={title} className="fixed inset-y-0 right-0 z-40 w-full max-w-xl overflow-y-auto border-l border-veil/15 bg-[var(--bg,#0b1220)] p-4 shadow-xl">
      <div className="mb-3 flex items-center justify-between"><h3 className="text-base font-semibold">{title}</h3><button type="button" className="text-xs underline" onClick={onClose}>Close</button></div>
      {children}
    </aside>
  );
}

export const CATEGORIES = ['network_configuration', 'tls_certificate', 'web_application', 'api_authorization', 'identity_configuration', 'cloud_iam', 'container_configuration', 'kubernetes_policy', 'vulnerability_prerequisite', 'software_version_exposure', 'security_control', 'lab_attack_emulation'];
export const ENVIRONMENTS = ['lab', 'isolated_lab', 'development', 'staging', 'production'];
