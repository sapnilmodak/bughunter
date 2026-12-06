'use client';

/** Detail views over single records: an asset's findings / relationships / evidence / history, a finding's evidence, an ingestion job, checkpoints and an outbox event. */
import { ReactNode, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Drawer, Empty, ErrorBox, KV, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { IcEvidence, INTELLIGENCE_PERMISSIONS as P, intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const msg = (e: unknown) => (e as Error)?.message || 'request failed';
const LINK = 'text-accent underline disabled:opacity-40';
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1 text-xs';
const PAGE = 25;

type Q = { isLoading: boolean; error: unknown; refetch: () => void };
function State({ q, children }: { q: Q; children: ReactNode }) {
  if (q.isLoading) return <LoadingSpinner size="sm" />;
  if (q.error) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  return <>{children}</>;
}

/** Evidence metadata with on-demand content and an integrity check against the stored hash. */
function EvidenceRows({ ws, items, empty }: { ws: string; items: IcEvidence[]; empty: string }) {
  const [viewing, setViewing] = useState<string | null>(null);
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const verify = useMutation({
    mutationFn: (id: string) => intelligenceApi.verifyEvidence(ws, id),
    onSuccess: (r) => { toast(`Integrity ${r.integrity_status}`, r.integrity_status === 'verified' ? 'success' : 'error'); qc.invalidateQueries({ queryKey: ['ic', ws] }); },
    onError: (e) => toast(msg(e), 'error'),
  });
  const body = useQuery({ queryKey: ['ic', ws, 'evidence', viewing], queryFn: () => intelligenceApi.evidence(ws, viewing as string), enabled: !!viewing });
  if (!items.length) return <Empty>{empty}</Empty>;
  return (
    <ul className="space-y-2 text-xs">{items.map((e) => (
      <li key={e.evidence_id} className="rounded border border-veil/10 p-2">
        <div className="flex flex-wrap items-center gap-2"><b>{e.evidence_type}</b><span>{e.size_bytes} B{e.truncated ? ' (truncated)' : ''}</span><StatusBadge value={e.integrity_status} /><Badge>{e.classification}</Badge>
          <button type="button" className={LINK} onClick={() => setViewing(viewing === e.evidence_id ? null : e.evidence_id)}>{viewing === e.evidence_id ? 'hide' : 'view'}</button>
          <button type="button" className={LINK} disabled={verify.isPending} onClick={() => verify.mutate(e.evidence_id)}>verify</button></div>
        <div className="text-text-secondary">collected {fmt(e.collected_at)} · sha256 <code title={e.content_hash}>{e.content_hash.slice(0, 16)}</code></div>
        {viewing === e.evidence_id && <State q={body}><pre className="mt-1 max-h-48 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{body.data?.content || 'No content is stored for this item.'}{body.data?.truncated ? '\n…[stored truncated]' : ''}</pre></State>}
      </li>))}</ul>
  );
}

/** GET /intelligence/findings/{id}/evidence */
export function FindingEvidence({ ws, id }: { ws: string; id: string }) {
  const q = useQuery({ queryKey: ['ic', ws, 'finding-evidence', id], queryFn: () => intelligenceApi.findingEvidence(ws, id) });
  return <State q={q}><EvidenceRows ws={ws} items={q.data ?? []} empty="No evidence attached." /></State>;
}

// ---------------------------------------------------------------- asset sections
export type AssetSection = 'findings' | 'relationships' | 'evidence' | 'history';
export const ASSET_SECTIONS: { id: AssetSection; label: string }[] = [{ id: 'findings', label: 'Findings' }, { id: 'relationships', label: 'Relationships' }, { id: 'evidence', label: 'Evidence' }, { id: 'history', label: 'History' }];

function AssetFindings({ ws, id, onFinding }: { ws: string; id: string; onFinding: (findingId: string) => void }) {
  const [offset, setOffset] = useState(0);
  const q = useQuery({ queryKey: ['ic', ws, 'asset-findings', id, offset], queryFn: () => intelligenceApi.assetFindings(ws, id, PAGE, offset) });
  const d = q.data;
  return (
    <State q={q}>
      {!d?.items.length ? <Empty>No findings on this asset.</Empty> : (
        <>
          <ul className="space-y-1 text-xs">{d.items.map((f) => <li key={f.finding_id}><Badge tone={SEV[f.severity]}>{f.severity}</Badge> <button type="button" className={LINK} onClick={() => onFinding(f.finding_id)}>{f.title}</button> <StatusBadge value={f.lifecycle_status} /> <StatusBadge value={f.verification_status} /></li>)}</ul>
          <div className="mt-2 flex items-center gap-3 text-xs text-text-secondary"><span>{offset + 1}-{offset + d.items.length} of {d.total}</span>
            <button type="button" className={LINK} disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Prev</button>
            <button type="button" className={LINK} disabled={offset + PAGE >= d.total} onClick={() => setOffset(offset + PAGE)}>Next</button></div>
        </>
      )}
    </State>
  );
}

function AssetRelationships({ ws, id, onFinding }: { ws: string; id: string; onFinding: (findingId: string) => void }) {
  const [depth, setDepth] = useState(1);
  const [min, setMin] = useState(0);
  const q = useQuery({ queryKey: ['ic', ws, 'asset-relationships', id, depth, min], queryFn: () => intelligenceApi.assetRelationships(ws, id, depth, min) });
  const g = q.data;
  const node = (n: string) => g?.nodes.find((x) => x.id === n);
  const label = (n: string) => {
    const x = node(n);
    if (!x) return <code>{n.slice(0, 8)}</code>;
    if (x.kind === 'finding') return <button type="button" className={LINK} onClick={() => onFinding(x.id)}>{x.label}</button>;
    return <span className={n === id ? 'font-medium' : ''}>{x.label} <span className="text-text-secondary">({x.type.replace(/_/g, ' ')})</span></span>;
  };
  return (
    <>
      <div className="mb-2 flex flex-wrap gap-3 text-xs text-text-secondary">
        <label>Depth<select value={depth} onChange={(e) => setDepth(Number(e.target.value))} className={`ml-2 ${FIELD}`}><option value={1}>1 hop</option><option value={2}>2 hops</option></select></label>
        <label>Minimum confidence<select value={min} onChange={(e) => setMin(Number(e.target.value))} className={`ml-2 ${FIELD}`}>{[0, 0.25, 0.5, 0.75, 0.9].map((v) => <option key={v} value={v}>{v}</option>)}</select></label>
      </div>
      <State q={q}>
        {g?.truncated && <p role="alert" className="mb-2 text-xs text-amber-300">Truncated at {g.limits.max_nodes} nodes / {g.limits.max_edges} edges.</p>}
        {!g?.edges.length ? <Empty>No relationship at this depth and confidence.</Empty> : (
          <ul className="space-y-1 text-xs">{g.edges.map((e) => <li key={e.rel_id} className="rounded border border-veil/10 p-2">{label(e.source_id)} <code>{e.rel_type}</code> {label(e.target_id)}<div className="text-text-secondary"><StatusBadge value={e.status} /> confidence {e.confidence} · last observed {fmt(e.last_observed)}</div></li>)}</ul>
        )}
      </State>
    </>
  );
}

function AssetEvidence({ ws, id }: { ws: string; id: string }) {
  const q = useQuery({ queryKey: ['ic', ws, 'asset-evidence', id], queryFn: () => intelligenceApi.assetEvidence(ws, id) });
  return <State q={q}><p className="mb-2 text-xs text-text-secondary">Evidence linked to this asset or to its findings (newest first, at most 100).</p><EvidenceRows ws={ws} items={q.data ?? []} empty="No evidence is linked to this asset or its findings." /></State>;
}

function AssetHistory({ ws, id }: { ws: string; id: string }) {
  const q = useQuery({ queryKey: ['ic', ws, 'asset-history', id], queryFn: () => intelligenceApi.assetHistory(ws, id) });
  const d = q.data;
  return (
    <State q={q}>
      {d && (
        <>
          <dl><KV label="First seen">{fmt(d.first_seen)}</KV><KV label="Last observed">{fmt(d.last_seen)}</KV></dl>
          <h4 className="mb-1 mt-3 text-xs font-medium">Observations ({d.observations.length}, latest 50 at most)</h4>
          {d.observations.length === 0 ? <Empty>No observation recorded.</Empty> : (
            <ul className="space-y-1 text-xs">{d.observations.map((o) => (
              <li key={o.observation_id}>{o.attributes && Object.keys(o.attributes).length > 0
                ? <details><summary className="cursor-pointer">{fmt(o.observed_at)}</summary><pre className="mt-1 max-h-40 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(o.attributes, null, 2)}</pre></details>
                : fmt(o.observed_at)}</li>))}</ul>
          )}
          <h4 className="mb-1 mt-3 text-xs font-medium">Sources</h4>
          {d.sources.length === 0 ? <Empty>No source recorded.</Empty> : <ul className="space-y-1 text-xs">{d.sources.map((s, i) => <li key={i}><Badge>{s.source_engine}</Badge> <code>{s.source_table}#{s.source_id}</code> <span className="text-text-secondary">ingested {fmt(s.last_ingested_at)}</span></li>)}</ul>}
        </>
      )}
    </State>
  );
}

export function AssetSectionView({ ws, id, section, onFinding }: { ws: string; id: string; section: AssetSection; onFinding: (findingId: string) => void }) {
  if (section === 'findings') return <AssetFindings key={id} ws={ws} id={id} onFinding={onFinding} />;
  if (section === 'relationships') return <AssetRelationships key={id} ws={ws} id={id} onFinding={onFinding} />;
  if (section === 'evidence') return <AssetEvidence key={id} ws={ws} id={id} />;
  return <AssetHistory key={id} ws={ws} id={id} />;
}

// ---------------------------------------------------------------- ingestion job
/** GET /intelligence/ingestion/jobs/{batch_id}: polls while the batch is running. */
export function JobDrawer({ ws, id, onClose, onRetry, canRetry }: { ws: string; id: string; onClose: () => void; onRetry: (batchId: string) => void; canRetry: boolean }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ['ic', ws, 'job', id],
    queryFn: async () => {
      const b = await intelligenceApi.job(ws, id);
      if (b.status !== 'running') qc.invalidateQueries({ queryKey: ['ic', ws, 'jobs'] });
      return b;
    },
    refetchInterval: (query: any) => (query?.state?.data?.status === 'running' ? 1500 : false),
  });
  const b = q.data;
  const retryable = b?.status === 'failed' || b?.status === 'partial';
  return (
    <Drawer title={b ? `Ingestion job: ${b.adapter_id}` : 'Ingestion job'} onClose={onClose}>
      <State q={q}>
        {b && (
          <>
            <dl>
              <KV label="Job id"><code className="break-all text-xs">{b.batch_id}</code></KV><KV label="Status"><StatusBadge value={b.status} />{b.status === 'running' && <span className="ml-2 text-xs text-text-secondary">refreshing…</span>}</KV>
              <KV label="Source engine">{b.source_engine}</KV><KV label="Started">{fmt(b.started_at)}</KV><KV label="Completed">{b.completed_at ? fmt(b.completed_at) : 'not finished'}</KV>
            </dl>
            <h3 className="mb-1 mt-4 text-sm font-medium">Counts</h3>
            {Object.keys(b.counts).length === 0 ? <Empty>Counts are written when the job finishes.</Empty> : <dl>{Object.entries(b.counts).map(([k, v]) => <KV key={k} label={k.replace(/_/g, ' ')}>{v}</KV>)}</dl>}
            <h3 className="mb-1 mt-4 text-sm font-medium">Errors ({b.errors.length}{b.errors.length >= 50 ? ', first 50 kept' : ''})</h3>
            {b.errors.length === 0 ? <Empty>None recorded.</Empty> : <ul className="space-y-1 text-xs text-red-300">{b.errors.map((e, i) => <li key={i} className="break-all"><code>{e.source_id}</code>: {e.error}</li>)}</ul>}
            {retryable && <button type="button" disabled={!canRetry} onClick={() => { onRetry(b.batch_id); onClose(); }} className="mt-4 rounded border border-accent/40 px-3 py-1.5 text-sm text-accent disabled:opacity-40">Retry as a new job</button>}
            {retryable && !canRetry && <p className="mt-1 text-xs text-text-secondary">Retrying requires {P.ingest}.</p>}
          </>
        )}
      </State>
    </Drawer>
  );
}

// ---------------------------------------------------------------- checkpoints
/** GET /intelligence/checkpoints, with a confirmed reset. */
export function Checkpoints({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [target, setTarget] = useState<string | null>(null);
  const q = useQuery({ queryKey: ['ic', ws, 'checkpoints'], queryFn: () => intelligenceApi.checkpoints(ws) });
  const reset = useMutation({
    mutationFn: (adapter: string) => intelligenceApi.resetCheckpoint(ws, adapter),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast('Checkpoint cleared; the next resumable run starts from the beginning', 'success'); },
    onError: (e) => toast(msg(e), 'error'),
    onSettled: () => setTarget(null),
  });
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Ingestion checkpoints</h3>
      <p className="mb-2 text-xs text-text-secondary">The high-water mark each adapter resumes from. Only a completed, unbounded run advances it.</p>
      <State q={q}>
        {!q.data?.items.length ? <Empty>No checkpoint yet.</Empty> : (
          <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Adapter</th><th>Resumes from</th><th>Set by job</th><th>Updated</th><th /></tr></thead>
            <tbody>{q.data.items.map((c) => (
              <tr key={c.adapter_id} className="border-t border-veil/10"><td className="py-1"><code>{c.adapter_id}</code></td><td>{fmt(c.high_water)}</td><td><code title={c.batch_id ?? ''}>{c.batch_id?.slice(0, 8) ?? '-'}</code></td><td>{fmt(c.updated_at)}</td>
                <td className="text-right"><button type="button" className={LINK} disabled={!has(P.ingest)} onClick={() => setTarget(c.adapter_id)}>Reset</button></td></tr>))}</tbody></table>
        )}
      </State>
      <ConfirmDialog open={!!target} title={`Reset the checkpoint of ${target ?? ''}?`} confirmLabel="Reset checkpoint" busy={reset.isPending} onCancel={() => setTarget(null)} onConfirm={() => target && reset.mutate(target)}>
        <p>The next resumable run of this adapter reads its whole source again. Records are matched by canonical identity, so nothing is duplicated.</p>
      </ConfirmDialog>
    </GlassCard>
  );
}

// ---------------------------------------------------------------- outbox event
/** GET /intelligence/events/{event_id}, with a confirmed replay. */
export function EventDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [confirm, setConfirm] = useState(false);
  const q = useQuery({ queryKey: ['ic', ws, 'event', id], queryFn: () => intelligenceApi.event(ws, id) });
  const replay = useMutation({
    mutationFn: () => intelligenceApi.replayEvent(ws, id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast('Event queued for replay', 'success'); },
    onError: (e) => toast(msg(e), 'error'),
    onSettled: () => setConfirm(false),
  });
  const e = q.data;
  return (
    <Drawer title={e ? e.event_type : 'Event'} onClose={onClose}>
      <State q={q}>
        {e && (
          <>
            <dl>
              <KV label="Event id"><code className="break-all text-xs">{e.event_id}</code></KV><KV label="Status"><StatusBadge value={e.status} /></KV><KV label="Attempts">{e.attempts}</KV>
              <KV label="Entity"><code className="break-all text-xs">{e.entity_kind}:{e.entity_id}</code></KV><KV label="Source">{e.source}</KV>
              <KV label="Correlation id"><code className="break-all text-xs">{e.correlation_id}</code></KV><KV label="Occurred">{fmt(e.occurred_at)}</KV>
              <KV label="Processed">{e.processed_at ? fmt(e.processed_at) : 'not processed'}</KV>
              {e.status === 'pending' && <KV label="Next attempt">{fmt(e.next_attempt_at)}</KV>}
              <KV label="Schema version">{e.schema_version}</KV>
            </dl>
            {e.last_error && <p role="alert" className="mt-2 break-all text-xs text-red-300">{e.last_error}</p>}
            <h3 className="mb-1 mt-4 text-sm font-medium">Payload</h3>
            {e.payload ? <pre className="max-h-64 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(e.payload, null, 2)}</pre> : <Empty>No payload.</Empty>}
            {(e.status === 'dead' || e.status === 'processed') && <button type="button" disabled={!has(P.ingest)} onClick={() => setConfirm(true)} className="mt-3 rounded border border-veil/20 px-3 py-1 text-xs disabled:opacity-40">Replay event</button>}
            {!has(P.ingest) && <p className="mt-1 text-xs text-text-secondary">Replaying requires {P.ingest}.</p>}
          </>
        )}
      </State>
      <ConfirmDialog open={confirm} title="Replay this event?" tone="primary" confirmLabel="Replay" busy={replay.isPending} onCancel={() => setConfirm(false)} onConfirm={() => replay.mutate()}>
        <p>The event returns to the pending queue with its attempt count reset and is delivered to its consumer again.</p>
      </ConfirmDialog>
    </Drawer>
  );
}
