'use client';

import { ReactNode, useState } from 'react';
import { Badge } from '@/components/features/platform-audit/shared';
import { btn, btnDanger, errMsg, inputCls } from '@/components/features/campaigns/common';

export { btn, btnDanger, errMsg, inputCls };
export const TONE: Record<string, string> = {
  READY: 'text-emerald-300 border-emerald-400/40', healthy: 'text-emerald-300 border-emerald-400/40', active: 'text-emerald-300 border-emerald-400/40', CONNECTED: 'text-emerald-300 border-emerald-400/40',
  enrolled: 'text-emerald-300 border-emerald-400/40', online: 'text-emerald-300 border-emerald-400/40', valid: 'text-emerald-300 border-emerald-400/40', REVOCATION_ENFORCED: 'text-emerald-300 border-emerald-400/40',
  success: 'text-emerald-300 border-emerald-400/40', reachable: 'text-emerald-300 border-emerald-400/40',
  DEGRADED: 'text-amber-300 border-amber-400/40', degraded: 'text-amber-300 border-amber-400/40', MAINTENANCE: 'text-amber-300 border-amber-400/40', IDLE: 'text-amber-300 border-amber-400/40',
  pending: 'text-amber-300 border-amber-400/40', INITIALIZING: 'text-amber-300 border-amber-400/40', STOPPING: 'text-amber-300 border-amber-400/40', expiring: 'text-amber-300 border-amber-400/40',
  stale: 'text-amber-300 border-amber-400/40', REVOCATION_PENDING: 'text-amber-300 border-amber-400/40', REVOCATION_REQUESTED: 'text-amber-300 border-amber-400/40', registered: 'text-cyan-300 border-cyan-400/40',
  REGISTERED: 'text-cyan-300 border-cyan-400/40', unhealthy: 'text-red-300 border-red-400/40', FAILED: 'text-red-300 border-red-400/40', REVOKED: 'text-red-300 border-red-400/40', revoked: 'text-red-300 border-red-400/40',
  expired: 'text-orange-300 border-orange-400/40', EXPIRED: 'text-orange-300 border-orange-400/40', denied: 'text-red-300 border-red-400/40', failure: 'text-red-300 border-red-400/40',
  REVOCATION_FAILED: 'text-red-300 border-red-400/40', offline: 'text-red-300 border-red-400/40', unreachable: 'text-red-300 border-red-400/40', inactive: 'text-slate-300 border-slate-400/40',
  STOPPED: 'text-slate-300 border-slate-400/40', superseded: 'text-slate-300 border-slate-400/40',DISCONNECTED: 'text-slate-300 border-slate-400/40', unknown: 'text-slate-300 border-slate-400/40', never_seen: 'text-slate-300 border-slate-400/40',
};
/** agents:operate (day-to-day changes inside campaigns you hold a role in) or agents:admin. Deactivation, revocation and trust decisions stay admin-only. */
export const canOperate = (perm: { has: (p: string) => boolean }) => perm.has('agents:operate') || perm.has('agents:admin');
export const St = ({ v }: { v?: string | null }) => (v ? <Badge tone={TONE[v]}>{v.replace(/_/g, ' ').toLowerCase()}</Badge> : <span className="text-text-secondary">-</span>);

/** Pagination footer: limit/offset paging against the API's {items,total,limit,offset}. */
export function Pager({ total, limit, offset, onChange }: { total: number; limit: number; offset: number; onChange: (o: number) => void }) {
  if (total <= limit) return <p className="mt-2 text-xs text-text-secondary">{total} item(s)</p>;
  return (
    <div className="mt-2 flex items-center gap-3 text-xs text-text-secondary">
      <button type="button" className={btn} disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>Previous</button>
      <span>{offset + 1}-{Math.min(total, offset + limit)} of {total}</span>
      <button type="button" className={btn} disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>Next</button>
    </div>
  );
}

/** A destructive action that always asks for a reason first (the API requires one and audits it). */
export function ReasonAction({ label, danger = true, disabled, onSubmit, hint }: { label: string; danger?: boolean; disabled?: boolean; hint?: string; onSubmit: (reason: string) => void }) {
  const [open, setOpen] = useState(false); const [reason, setReason] = useState('');
  if (!open) return <button type="button" className={danger ? btnDanger : btn} disabled={disabled} onClick={() => setOpen(true)}>{label}</button>;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded border border-veil/15 p-2 text-sm" role="group" aria-label={`${label} confirmation`}>
      <input aria-label={`${label} reason`} autoFocus placeholder={hint ?? 'reason (recorded in the audit trail)'} value={reason} onChange={(e) => setReason(e.target.value)} className={`${inputCls} w-72`} />
      <button type="button" className={danger ? btnDanger : btn} disabled={!reason.trim()} onClick={() => { onSubmit(reason.trim()); setOpen(false); setReason(''); }}>Confirm {label.toLowerCase()}</button>
      <button type="button" className="text-xs underline" onClick={() => { setOpen(false); setReason(''); }}>Cancel</button>
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="flex flex-col gap-1 text-xs text-text-secondary">{label}{children}</label>;
}

export function Table({ head, children }: { head: string[]; children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary">{head.map((h) => <th key={h} className="pr-3 pb-1 font-normal">{h}</th>)}</tr></thead><tbody>{children}</tbody></table>
    </div>
  );
}

/** Honest revocation result: shows the state AND that the remote process was not confirmed stopped. */
export function RevocationResult({ r }: { r: { state: string; last_error?: string | null; enforcement?: { remote_confirmed?: boolean; note?: string } } }) {
  return (
    <div role="status" className="mt-2 rounded border border-veil/15 p-2 text-xs">
      <St v={r.state} /> {r.last_error && <span className="text-red-300"> {r.last_error}</span>}
      {r.enforcement?.note && <p className="mt-1 text-text-secondary">{r.enforcement.note}</p>}
    </div>
  );
}
