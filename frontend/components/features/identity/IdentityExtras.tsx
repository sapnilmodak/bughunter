'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { IdEvaluation, identityApi } from '@/lib/api/identity';
import { Badge, Drawer, Empty, ErrorBox, KV, StatusBadge } from '@/components/features/platform-audit/shared';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
export const RES_TONES: Record<string, string> = { ALLOWED: 'text-success border-success/40', DENIED: 'text-error border-error/40', CONDITIONAL: 'text-warning border-warning/40', UNKNOWN: 'text-text-secondary border-theme', NOT_EVALUATED: 'text-text-secondary border-theme' };
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1';

/** The full recorded evaluation: verdict, the request that was evaluated, the trace and every limitation. */
export function EvaluationDetail({ r }: { r: IdEvaluation }) {
  return (
    <div className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center gap-2"><Badge tone={RES_TONES[r.result]}>{r.result}</Badge><span className="text-xs text-text-secondary">confidence {Number(r.confidence ?? 0).toFixed(2)}</span><Badge>{r.provider}</Badge></div>
      <dl>
        <KV label="Evaluation id"><code className="break-all text-xs">{r.evaluation_id}</code></KV>
        <KV label="Principal"><span className="break-all">{r.principal}</span></KV>
        <KV label="Action"><code>{r.action}</code></KV>
        <KV label="Resource"><code className="break-all">{r.resource}</code></KV>
      </dl>
      <section><h4 className="mb-1 text-xs font-medium">Trace</h4>{r.trace.length ? <ol className="list-decimal pl-5 text-xs">{r.trace.map((t, i) => <li key={i}>{t}</li>)}</ol> : <p className="text-xs text-text-secondary">No trace was recorded.</p>}</section>
      {r.conditions.length > 0 && <section><h4 className="mb-1 text-xs font-medium">Conditions that were not evaluated</h4><ul className="list-disc pl-5 text-xs text-warning">{r.conditions.map((c) => <li key={c}>{c}</li>)}</ul></section>}
      {r.unresolved.length > 0 && <section><h4 className="mb-1 text-xs font-medium">Unresolved</h4><ul className="list-disc pl-5 text-xs text-warning">{r.unresolved.map((c) => <li key={c}>{c}</li>)}</ul></section>}
      <section><h4 className="mb-1 text-xs font-medium">Not visible to this evaluation</h4>{r.unresolved_context.length ? <ul className="list-disc pl-5 text-xs text-text-secondary">{r.unresolved_context.map((c) => <li key={c}>{c}</li>)}</ul> : <p className="text-xs text-text-secondary">Nothing was recorded as hidden.</p>}</section>
      <section><h4 className="mb-1 text-xs font-medium">Policies</h4>{r.policy_refs.length ? <ul className="space-y-1 text-xs">{r.policy_refs.map((p) => <li key={p} className="break-all">{p}</li>)}</ul> : <p className="text-xs text-text-secondary">No policy took part.</p>}</section>
      <section><h4 className="mb-1 text-xs font-medium">Evidence</h4>{r.evidence.length ? <ul className="space-y-1 text-xs">{r.evidence.map((e, i) => <li key={i} className="rounded border border-veil/10 p-2"><span className="break-all">{e.source} &middot; {e.locator}</span><div className="text-text-secondary">collected {fmt(e.collected_at)} by {e.collector} ({e.scope})</div></li>)}</ul> : <p className="text-xs text-text-secondary">No evidence references.</p>}</section>
    </div>
  );
}

/** Loads a recorded evaluation by id (GET /identity/permissions/evaluations/{id}), e.g. one cited in a report or ticket. */
export function EvaluationDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['id', ws, 'evaluation', id], queryFn: () => identityApi.evaluation(ws, id), retry: false });
  return (
    <Drawer title="Recorded evaluation" onClose={onClose}>
      {q.isLoading ? <LoadingSpinner /> : q.error ? (
        (q.error as any)?.response?.status === 404 ? <Empty>No evaluation with this id exists in this workspace.</Empty> : <ErrorBox error={q.error} onRetry={() => q.refetch()} />
      ) : q.data && <EvaluationDetail r={q.data} />}
    </Drawer>
  );
}

export function EvaluationLookup({ ws }: { ws: string }) {
  const [id, setId] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const valid = /^[0-9a-fA-F-]{8,64}$/.test(id.trim());
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Open a recorded evaluation</h3>
      <p className="mb-2 text-xs text-text-secondary">Every evaluation is stored with its trace and limitations. Paste an evaluation id from a report, ticket or audit entry to review exactly what was decided and why.</p>
      <form className="flex flex-wrap gap-2 text-sm" onSubmit={(e) => { e.preventDefault(); if (valid) setOpen(id.trim()); }}>
        <input aria-label="Evaluation id" value={id} onChange={(e) => setId(e.target.value)} placeholder="Evaluation id (UUID)" className={`w-full max-w-md font-mono text-xs ${FIELD}`} />
        <button type="submit" disabled={!valid} className="rounded border border-veil/20 px-3 py-1 disabled:opacity-40">Open</button>
      </form>
      {open && <EvaluationDrawer ws={ws} id={open} onClose={() => setOpen(null)} />}
    </GlassCard>
  );
}

/** GET /identity/providers/{provider}/health plus the provider summary. */
export function ProviderDrawer({ ws, provider, onClose }: { ws: string; provider: string; onClose: () => void }) {
  const h = useQuery({ queryKey: ['id', ws, 'provider-health', provider], queryFn: () => identityApi.providerHealth(ws, provider) });
  const s = useQuery({ queryKey: ['id', ws, 'provider', provider], queryFn: () => identityApi.provider(ws, provider) });
  return (
    <Drawer title={`Provider: ${provider}`} onClose={onClose}>
      {h.isLoading ? <LoadingSpinner /> : h.error ? <ErrorBox error={h.error} onRetry={() => h.refetch()} /> : h.data && (
        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap items-center gap-2"><Badge tone={h.data.healthy ? 'text-success border-success/40' : 'text-warning border-warning/40'}>{h.data.healthy ? 'healthy' : h.data.connectors.length ? 'attention needed' : 'no connector'}</Badge>
            {s.data?.nodes?.total != null && <span className="text-xs text-text-secondary">{s.data.nodes.total} identities collected</span>}</div>
          {h.data.connectors.length === 0 ? <Empty>No connector is configured for this provider yet. Add one on the Connectors tab.</Empty> : h.data.connectors.map((c) => (
            <section key={c.connector} className="rounded border border-veil/15 p-3">
              <div className="flex flex-wrap items-center gap-2"><strong>{c.connector}</strong><StatusBadge value={c.status} /></div>
              <p className="mt-1 text-xs text-text-secondary">Last success {fmt(c.last_success)}</p>
              {c.last_error && <p role="alert" className="mt-1 text-xs text-error">{c.last_error}</p>}
              <h4 className="mb-1 mt-2 text-xs font-medium">Recent jobs</h4>
              {c.recent_jobs.length === 0 ? <p className="text-xs text-text-secondary">No collection has run.</p> : <ul className="space-y-1 text-xs">{c.recent_jobs.map((j) => <li key={j.job_id} className="flex flex-wrap items-center gap-2"><StatusBadge value={j.status} /><span className="text-text-secondary">{fmt(j.started_at)}</span>{j.error && <span className="text-error">{j.error}</span>}</li>)}</ul>}
            </section>))}
        </div>)}
    </Drawer>
  );
}
