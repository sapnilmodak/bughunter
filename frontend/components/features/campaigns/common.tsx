'use client';

import { ReactNode, useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { workspacesApi } from '@/lib/api/workspaces';
import { ChainCheck } from '@/lib/api/campaigns';
import { Badge } from '@/components/features/platform-audit/shared';
import { WORKSPACE_EVENT, getSelectedWorkspace, selectWorkspace } from '@/lib/workspace';

export const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
export const errMsg = (e: unknown) => (e as any)?.response?.data?.detail || (e as Error)?.message || 'request failed';
export const btn = 'rounded border border-accent/50 px-3 py-1.5 text-accent disabled:opacity-40';
export const btnDanger = 'rounded border border-red-400/50 px-3 py-1.5 text-red-300 disabled:opacity-40';
export const inputCls = 'rounded border border-veil/15 bg-transparent px-3 py-1.5';
export const STATUS_TONE: Record<string, string> = {
  active: 'text-emerald-300 border-emerald-400/40', approved: 'text-cyan-300 border-cyan-400/40', pending_approval: 'text-amber-300 border-amber-400/40', draft: 'text-slate-300 border-slate-400/40',
  suspended: 'text-red-300 border-red-400/40', completed: 'text-slate-300 border-slate-400/40', expired: 'text-orange-300 border-orange-400/40', cancelled: 'text-slate-400 border-slate-500/40',
  online: 'text-emerald-300 border-emerald-400/40', stale: 'text-amber-300 border-amber-400/40', offline: 'text-red-300 border-red-400/40', revoked: 'text-red-300 border-red-400/40',
  never_seen: 'text-slate-300 border-slate-400/40', awaiting_enrollment: 'text-amber-300 border-amber-400/40', enrolled: 'text-emerald-300 border-emerald-400/40',
  passed: 'text-emerald-300 border-emerald-400/40', FAILED: 'text-red-300 border-red-400/40', deleted: 'text-slate-400 border-slate-500/40',
};

/** Workspace picker shared with the other Phase 1-3 screens (same sessionStorage key). */
export function useWorkspace(): { ws: string; setWs: (w: string) => void; list: { workspace_id: string; name: string }[]; isLoading: boolean; error: unknown; refetch: () => void } {
  const [ws, setWsState] = useState('');
  useEffect(() => {
    const sync = () => setWsState(getSelectedWorkspace());
    sync();
    window.addEventListener(WORKSPACE_EVENT, sync);
    return () => window.removeEventListener(WORKSPACE_EVENT, sync);
  }, []);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && data?.workspaces?.length) setWsState(data.workspaces[0].workspace_id); }, [ws, data]);
  const setWs = (w: string) => { setWsState(w); selectWorkspace(w); };
  return { ws, setWs, list: data?.workspaces ?? [], isLoading, error, refetch };
}

export function WorkspaceSelect({ ws, setWs, list }: { ws: string; setWs: (w: string) => void; list: { workspace_id: string; name: string }[] }) {
  return (
    <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
      <select aria-label="Workspace" value={ws} onChange={(e) => setWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
        {list.map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
      </select>
    </label>
  );
}

export const Need = ({ perm }: { perm: string }) => <p className="mb-2 text-xs text-text-secondary">Requires the {perm} permission.</p>;

/** Result of a hash-chain verification: always shown next to a trail so a broken chain cannot be missed. */
export function ChainBadge({ check, label = 'Hash chain' }: { check?: ChainCheck; label?: string }) {
  if (!check) return null;
  return check.ok
    ? <Badge tone="text-emerald-300 border-emerald-400/40">{label} verified · {check.checked} entries</Badge>
    : <span role="alert"><Badge tone="text-red-300 border-red-400/40">{label} BROKEN at #{check.first_bad_seq}: {check.reason}</Badge></span>;
}

export function Short({ v, n = 12 }: { v?: string | null; n?: number }) {
  return v ? <span title={v} className="font-mono text-xs">{v.slice(0, n)}…</span> : <span className="text-text-secondary">-</span>;
}

export function Section({ children }: { children: ReactNode }) {
  return <div className="mt-3 text-xs uppercase tracking-wide text-text-secondary">{children}</div>;
}

export function Json({ value }: { value: unknown }) {
  return <pre className="max-h-64 overflow-auto rounded bg-black/20 p-2 text-xs">{JSON.stringify(value, null, 2)}</pre>;
}

export const toUnix = (local: string) => (local ? Math.floor(new Date(local).getTime() / 1000) : undefined);
