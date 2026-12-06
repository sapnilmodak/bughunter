'use client';

import { Badge } from '@/components/features/platform-audit/shared';
import { Drawer, Json } from '@/components/features/validation/ui';
import { Field, Pager, ReasonAction, Table, btn, btnDanger, errMsg, inputCls } from '@/components/features/redteam-ops/ui';

export { Drawer, Json, Field, Pager, ReasonAction, Table, btn, btnDanger, errMsg, inputCls };

const G = 'text-emerald-700 dark:text-emerald-300 border-emerald-400/40', A = 'text-amber-700 dark:text-amber-300 border-amber-400/40', R = 'text-red-700 dark:text-red-300 border-red-400/40';
const C = 'text-cyan-700 dark:text-cyan-300 border-cyan-400/40', S = 'text-slate-600 dark:text-slate-300 border-slate-400/40';
export const TONE: Record<string, string> = {
  succeeded: G, applied: G, active: G, trusted: G, completed: G, enrolled: G, online: G, healthy: G, success: G, ok: G, valid: G,
  failed: R, rejected: R, revoked: R, offline: R, unhealthy: R, denied: R, failure: R, expired: A,
  queued: A, cancel_requested: A, paused: A, pending: A, stale: A, degraded: A, rolled_back: A, rollback_pending: A, superseded: S,
  delivered: C, running: C, offered: C, canary: C, stable: G,
  cancelled: S, skipped: S, none: S, never_seen: S, unknown: S,
};
export const St = ({ v }: { v?: string | boolean | null }) => (v === null || v === undefined || v === '' ? <span className="text-text-secondary">-</span> : <Badge tone={TONE[String(v)]}>{String(v).replace(/_/g, ' ').toLowerCase()}</Badge>);
export const short = (s?: string | null, n = 8) => (s ? s.slice(0, n) : '-');
export const days = (until?: number | null) => (until ? `${Math.max(0, Math.round((until - Date.now() / 1000) / 86400))} d` : '-');
export const canOperate = (perm: { has: (p: string) => boolean }) => perm.has('agents:operate') || perm.has('agents:admin');
export const isAdmin = (perm: { has: (p: string) => boolean }) => perm.has('agents:admin');
export type Perm = { has: (p: string) => boolean; loading: boolean };
