'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { IcReadinessItem, IcReadinessState, INTELLIGENCE_PERMISSIONS, intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';

const STATE: Record<IcReadinessState, { label: string; tone?: string }> = {
  ready: { label: 'Ready to ingest', tone: 'text-cyan-300 border-cyan-400/35 bg-cyan-500/10' },
  new_data: { label: 'New data available', tone: 'text-amber-300 border-amber-400/35 bg-amber-500/10' },
  synced: { label: 'Up to date', tone: 'text-emerald-300 border-emerald-400/35 bg-emerald-500/10' },
  no_source_data: { label: 'No data yet' },
  source_missing: { label: 'Not used yet' },
  owned_elsewhere: { label: 'Owned by another workspace', tone: 'text-red-300 border-red-400/35 bg-red-500/10' },
};
const title = (id: string) => id.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');

/**
 * What each data source can give this workspace right now, and the one next action for it. Intelligence Core does not scan anything:
 * it organises results that the platform's scanners already stored, so an empty workspace usually means "no scan has been run yet",
 * or "data exists but nobody has pressed Ingest". This panel says which, per source.
 */
export function SourceReadiness({ ws, onDone }: { ws: string; onDone?: () => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const can = has(INTELLIGENCE_PERMISSIONS.ingest);
  const [assign, setAssign] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ['ic', ws, 'readiness'],
    queryFn: () => intelligenceApi.readiness(ws),
    refetchInterval: (query: any) => (query?.state?.data?.items?.some((i: IcReadinessItem) => i.running) ? 1500 : false),
  });
  const refresh = () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); onDone?.(); };
  const one = useMutation({
    mutationFn: (id: string) => intelligenceApi.runIngestion(ws, id, assign),
    onSuccess: () => { refresh(); toast('Ingestion started', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not start ingestion', 'error'),
  });
  const all = useMutation({
    mutationFn: () => intelligenceApi.runAll(ws, assign),
    onSuccess: (r) => {
      refresh();
      const why = r.skipped.filter((s) => s.state === 'needs_assignment');
      setNote(r.started.length
        ? `Started ${r.started.length} source(s): ${r.started.map((b) => title(b.adapter_id)).join(', ')}. Results appear below and in every tab as each finishes.${why.length ? ` ${why.length} source(s) were skipped until you tick the confirmation box.` : ''}`
        : why.length ? 'Nothing was started: the sources with data have no owner yet. Tick the confirmation box and press the button again.' : 'Nothing to ingest: no source has new data. Run a scan or an audit first (see the list below).');
    },
    onError: (e: Error) => toast(e.message || 'Could not start ingestion', 'error'),
  });
  // When a run finishes, every screen's cached numbers (assets, findings, overview...) are stale: refresh them once.
  const running = !!q.data?.items.some((i) => i.running);
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) { qc.invalidateQueries({ queryKey: ['ic', ws] }); onDone?.(); }
    wasRunning.current = running;
  }, [running, qc, ws, onDone]);
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const { items, summary } = q.data;
  const anyRunning = running;
  const needsAssign = items.some((i) => i.runnable && i.needs_assignment);
  const nothing = summary.runnable === 0;
  const ordered = [...items].sort((a, b) => Number(b.runnable) - Number(a.runnable) || (b.source_rows_available ?? -1) - (a.source_rows_available ?? -1));

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={!can || nothing || all.isPending || anyRunning || (needsAssign && !assign && summary.runnable === summary.needs_assignment)} onClick={() => all.mutate()}
          className="rounded border border-accent/40 px-4 py-2 text-sm text-accent disabled:opacity-50">
          {all.isPending || anyRunning ? 'Ingesting…' : `Ingest everything available (${summary.runnable})`}
        </button>
        <span className="text-xs text-text-secondary">{summary.with_data} of {summary.adapters} sources have data; {summary.total_ingested} source records are already in this workspace.</span>
        {!can && <span className="text-xs text-amber-300">Needs the intelligence:ingest permission (Admin and Operator roles have it).</span>}
      </div>
      {needsAssign && (
        <label className="flex items-start gap-2 text-xs text-text-secondary">
          <input type="checkbox" className="mt-0.5" checked={assign} onChange={(e) => setAssign(e.target.checked)} />
          <span>I confirm that sources nobody owns yet (the marked ones below) may be assigned to this workspace. Each source table belongs to exactly one workspace at a time; the assignment is audited and never takes a source another workspace owns.</span>
        </label>
      )}
      {note && <p role="status" className="rounded border border-veil/10 p-2 text-xs">{note}</p>}
      <ul className="space-y-2">
        {ordered.map((i) => (
          <li key={i.adapter_id} className="rounded border border-veil/10 p-3 text-sm">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <b>{title(i.adapter_id)}</b> <Badge tone={STATE[i.state].tone}>{i.running ? 'Ingesting…' : STATE[i.state].label}</Badge>
                {i.runnable && i.needs_assignment && <span className="ml-2 text-[11px] text-amber-300">no owner yet: needs your confirmation</span>}
                <div className="text-xs text-text-secondary">{i.description}</div>
                <div className="mt-1 text-xs">
                  {i.source_rows_available == null ? 'Source not created yet' : `${i.source_rows_available} source row(s) available`}
                  {' · '}{i.records_ingested} ingested{i.pending_estimate ? ` · about ${i.pending_estimate} waiting` : ''}
                  {i.last_batch ? ` · last run ${i.last_batch.status}, ${fmt(i.last_batch.completed_at ?? i.last_batch.started_at)}` : ''}
                </div>
                {!i.runnable && i.state !== 'synced' && (
                  <div className="mt-1 text-xs text-text-secondary">{i.hint} {i.ui_path && i.state !== 'owned_elsewhere' && <Link href={i.ui_path} className="text-accent underline">Open</Link>}</div>
                )}
              </div>
              <button type="button" disabled={!can || !i.runnable || i.running || one.isPending || (i.needs_assignment && !assign)} onClick={() => one.mutate(i.adapter_id)}
                title={i.needs_assignment && !assign ? 'Tick the confirmation above first' : undefined}
                className="rounded border border-veil/20 px-3 py-1 text-xs disabled:opacity-40">{i.state === 'new_data' || i.state === 'synced' ? 'Ingest again' : 'Ingest'}</button>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Shown on an empty workspace instead of a wall of zeros: the three things to do, in order. */
export function GetStarted({ ws, workspaceName, go }: { ws: string; workspaceName?: string; go: (t: 'assets' | 'findings' | 'ingestion') => void }) {
  const q = useQuery({ queryKey: ['ic', ws, 'readiness'], queryFn: () => intelligenceApi.readiness(ws) });
  const noSourceAnywhere = q.data ? q.data.summary.with_data === 0 : false;
  return (
    <div className="space-y-3">
      <GlassCard>
        <h2 className="text-lg font-heading text-text-primary">Get started with this workspace</h2>
        <p className="mt-1 text-sm text-text-secondary">Intelligence Core does not scan anything itself. It organises what the platform&apos;s scanners and audits already found into one inventory of assets, findings, evidence and relationships. It stays empty until you bring that data in.</p>
        <ol className="mt-3 space-y-2 text-sm">
          <li><b>1. Workspace</b> <Badge tone="text-emerald-300 border-emerald-400/35 bg-emerald-500/10">done</Badge> <span className="text-text-secondary">{workspaceName ?? ws}: everything here is scoped to it.</span></li>
          <li><b>2. Bring in data</b> <span className="text-text-secondary">{noSourceAnywhere ? 'No scanner has produced data yet: run a scan or an audit (see the list below), then press Ingest.' : 'Press the button below. It is safe to repeat; nothing is duplicated.'}</span></li>
          <li><b>3. Explore</b> <span className="text-text-secondary">open </span>
            <button type="button" className="text-accent underline" onClick={() => go('assets')}>Asset Explorer</button> <span className="text-text-secondary">and </span>
            <button type="button" className="text-accent underline" onClick={() => go('findings')}>Findings Intelligence</button><span className="text-text-secondary">; risk, correlation and the relationship graph fill in automatically.</span></li>
        </ol>
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Data sources</h3>
        <SourceReadiness ws={ws} />
      </GlassCard>
    </div>
  );
}
