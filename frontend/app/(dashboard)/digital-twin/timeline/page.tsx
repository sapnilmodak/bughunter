'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Clock, Info, Plus, GitCompare, FileSearch, Link2 } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import {
  digitalTwinApi,
  digitalTwinEvidenceApi,
  type DtSnapshot,
  type DtSnapshotCompareResult,
} from '@/lib/api/digital-twin';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

function AddedRemovedList({ title, tone, total, items, render }: { title: string; tone: 'green' | 'red'; total: number; items: any[]; render: (i: any) => string }) {
  return (
    <div className="an-item" data-sev={tone === 'green' ? 'low' : 'high'}>
      <div className="an-item-head">
        <span className="an-item-title">{title}</span>
        <Tag tone={tone === 'green' ? 'green' : 'red'}>{total}</Tag>
      </div>
      {items.length === 0 ? (
        <p className="an-item-sub">None</p>
      ) : (
        <ul style={{ margin: '4px 0 0', paddingLeft: 18, fontSize: 13 }}>
          {items.map((i, idx) => (
            <li key={idx}>{render(i)}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

export default function DigitalTwinTimelinePage() {
  const router = useRouter();
  const qc = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [label, setLabel] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [a, setA] = useState('');
  const [b, setB] = useState('');
  const [compare, setCompare] = useState<DtSnapshotCompareResult | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [comparing, setComparing] = useState(false);
  // GET /snapshots/{id} caller (snapshot-detail panel) + POST /evidence-links caller (snapshot is
  // observation-backed, so is_analytical_output is always false for this artifact kind).
  const [detailId, setDetailId] = useState<string | null>(null);
  const [evidenceRef, setEvidenceRef] = useState('');
  const [evidenceLabel, setEvidenceLabel] = useState('');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const snapshots = useQuery({
    queryKey: ['dt', ws, twinId, 'snapshots'],
    queryFn: () => digitalTwinApi.listSnapshots(ws, twinId, 100),
    enabled: Boolean(ws && twinId),
  });

  const detail = useQuery({
    queryKey: ['dt', ws, 'snapshot', detailId],
    queryFn: () => digitalTwinApi.getSnapshot(ws, detailId as string),
    enabled: Boolean(ws && detailId),
  });

  const [linking, setLinking] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [linked, setLinked] = useState<string | null>(null);
  const linkEvidence = async () => {
    if (!detailId || !evidenceRef.trim()) return;
    setLinking(true); setLinkError(null);
    try {
      const r = await digitalTwinEvidenceApi.createEvidenceLink(ws, twinId, {
        artifact_kind: 'snapshot',
        artifact_id: detailId,
        evidence_ref: evidenceRef.trim(),
        is_analytical_output: false,
        label: evidenceLabel.trim() || undefined,
      });
      setLinked(r.link_id);
      setEvidenceRef(''); setEvidenceLabel('');
    } catch (e) {
      setLinkError(errMsg(e, 'Could not link evidence'));
    } finally {
      setLinking(false);
    }
  };

  if (!ws || !twinId) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Historical Timeline']} title="Historical Security Timeline" icon={Clock} />
        <section className="tz-card">
          <EmptyBlock icon={Info} title="No digital twin selected" text="Pick or create a digital twin from the Command Center first.">
            <button type="button" className="tz-btn" onClick={() => router.push('/digital-twin')}>
              Go to Command Center
            </button>
          </EmptyBlock>
        </section>
      </div>
    );
  }

  const snaps: DtSnapshot[] = snapshots.data ?? [];

  const createSnapshot = async () => {
    setCreateError(null);
    try {
      await digitalTwinApi.createSnapshot(ws, twinId, label || null);
      setLabel('');
      setCreating(false);
      await qc.invalidateQueries({ queryKey: ['dt', ws, twinId, 'snapshots'] });
    } catch (e) {
      setCreateError(errMsg(e, 'Could not create snapshot'));
    }
  };

  const runCompare = async () => {
    setCompareError(null);
    if (!a || !b) {
      setCompareError('pick two snapshots to compare');
      return;
    }
    setComparing(true);
    try {
      const result = await digitalTwinApi.compareSnapshots(ws, a, b);
      setCompare(result);
    } catch (e) {
      setCompareError(errMsg(e, 'Compare failed'));
    } finally {
      setComparing(false);
    }
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Historical Timeline']}
        title="Historical Security Timeline"
        icon={Clock}
        subtitle="Each snapshot is one rs_graphs row (Phase 3's content-addressed graph store) plus twin-specific metadata. Comparing two snapshots is a real diff over the underlying graph data, not re-scoped to the twin's current asset_scope."
        actions={
          <button type="button" className="tz-btn is-primary" onClick={() => setCreating((v) => !v)}>
            <Plus /> New snapshot
          </button>
        }
      />

      {creating && (
        <section className="tz-card">
          <div className="an-stack" style={{ gap: 10, maxWidth: 480 }}>
            <label className="flex flex-col gap-1 text-xs text-text-secondary">
              Label (optional)
              <input
                className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="e.g. pre-remediation baseline"
              />
            </label>
            {createError && <p style={{ color: 'var(--red)' }}>{createError}</p>}
            <div className="flex gap-2">
              <button type="button" className="tz-btn is-primary" onClick={createSnapshot}>
                Create snapshot
              </button>
              <button type="button" className="tz-btn" onClick={() => setCreating(false)}>
                Cancel
              </button>
            </div>
          </div>
        </section>
      )}

      {snapshots.isLoading && <PanelSkeleton rows={6} />}

      {snapshots.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load snapshots" message={errMsg(snapshots.error, 'Unknown error')} onRetry={() => snapshots.refetch()} />
        </section>
      )}

      {!snapshots.isLoading && !snapshots.isError && (
        <Card title="Snapshots" icon={Clock} sub={`${snaps.length} snapshot(s) for this twin`}>
          {snaps.length === 0 ? (
            <EmptyBlock icon={Clock} title="No snapshots yet" text="Create one above to capture this twin's current in-scope asset/relationship state for later comparison." />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Snapshot</th>
                    <th>Label</th>
                    <th>Assets</th>
                    <th>Relationships</th>
                    <th>Control coverage</th>
                    <th>Created</th>
                    <th>Compare</th>
                  </tr>
                </thead>
                <tbody>
                  {snaps.map((s) => (
                    <tr key={s.dt_snapshot_id} className="tz-row">
                      <td><span className="tz-ellipsis tz-mono" title={s.dt_snapshot_id}>{s.dt_snapshot_id}</span></td>
                      <td>{s.label || <span className="tz-muted">-</span>}</td>
                      <td>{s.asset_count}</td>
                      <td>{s.relationship_count}</td>
                      <td>{s.control_coverage_summary?.control_coverage_pct != null ? `${s.control_coverage_summary.control_coverage_pct}%` : <Tag tone="amber">UNKNOWN</Tag>}</td>
                      <td><RelTime value={s.created_at} seconds /></td>
                      <td>
                        <div className="flex gap-1">
                          <button type="button" className="tz-btn" onClick={() => setA(s.dt_snapshot_id)} aria-pressed={a === s.dt_snapshot_id}>
                            A
                          </button>
                          <button type="button" className="tz-btn" onClick={() => setB(s.dt_snapshot_id)} aria-pressed={b === s.dt_snapshot_id}>
                            B
                          </button>
                          <button type="button" className="tz-btn" onClick={() => setDetailId(detailId === s.dt_snapshot_id ? null : s.dt_snapshot_id)} aria-pressed={detailId === s.dt_snapshot_id}>
                            <FileSearch className="inline h-3 w-3" aria-hidden /> Detail
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {detailId && (
        <Card
          title="Snapshot detail"
          icon={FileSearch}
          sub={`GET /snapshots/${detailId}`}
          aside={<button type="button" className="tz-btn" onClick={() => setDetailId(null)}>Close</button>}
        >
          {detail.isLoading ? (
            <PanelSkeleton rows={4} title={false} />
          ) : detail.isError ? (
            <ErrorBlock title="Could not load this snapshot" message={errMsg(detail.error, 'Unknown error')} onRetry={() => detail.refetch()} />
          ) : detail.data ? (
            <div className="an-stack" style={{ gap: 10 }}>
              <div className="tz-strip" aria-label="Snapshot summary">
                <div className="tz-strip-cell"><span className="tz-strip-label">Label</span><b>{detail.data.label || '—'}</b></div>
                <div className="tz-strip-cell"><span className="tz-strip-label">Assets</span><b>{detail.data.asset_count}</b></div>
                <div className="tz-strip-cell"><span className="tz-strip-label">Relationships</span><b>{detail.data.relationship_count}</b></div>
                <div className="tz-strip-cell"><span className="tz-strip-label">Created</span><b><RelTime value={detail.data.created_at} seconds /></b></div>
              </div>
              <p className="an-item-sub" style={{ fontSize: 11 }}>rs_graphs id: <span className="tz-mono">{detail.data.rs_graph_id}</span></p>

              <p className="an-section-title">Link evidence to this snapshot</p>
              <p className="an-item-sub" style={{ fontSize: 12 }}>A snapshot is observation-backed, not a simulated/modeled artifact, so <code>is_analytical_output</code> is fixed to false here.</p>
              <div className="flex flex-wrap gap-3">
                <label className="flex flex-col gap-1 text-xs text-text-secondary">Evidence reference
                  <input className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary" value={evidenceRef} onChange={(e) => setEvidenceRef(e.target.value)} placeholder="evidence_intel manifest/checkpoint id" />
                </label>
                <label className="flex flex-col gap-1 text-xs text-text-secondary">Label (optional)
                  <input className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary" value={evidenceLabel} onChange={(e) => setEvidenceLabel(e.target.value)} />
                </label>
                <button type="button" className="tz-btn is-primary" style={{ alignSelf: 'end' }} onClick={linkEvidence} disabled={!evidenceRef.trim() || linking}>
                  <Link2 className="inline h-3 w-3" aria-hidden /> {linking ? 'Linking…' : 'Link evidence'}
                </button>
              </div>
              {linkError && <ErrorBlock title="Could not link evidence" message={linkError} />}
              {linked && <p className="an-item-sub" style={{ color: 'var(--green)' }}>Linked: <span className="tz-mono">{linked}</span></p>}
            </div>
          ) : null}
        </Card>
      )}

      <Card
        title="Compare snapshots"
        icon={GitCompare}
        sub="Pick snapshot A and B above (or paste ids below), then compare. The diff is real: assets/relationships added/removed, and criticality/lifecycle changes."
        aside={
          <button type="button" className="tz-btn is-primary" onClick={runCompare} disabled={comparing}>
            {comparing ? 'Comparing…' : 'Compare'}
          </button>
        }
      >
        <div className="flex flex-wrap gap-3" style={{ marginBottom: 12 }}>
          <label className="flex flex-col gap-1 text-xs text-text-secondary">
            Snapshot A
            <input className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary tz-mono" value={a} onChange={(e) => setA(e.target.value)} placeholder="dt_snapshot_id" />
          </label>
          <label className="flex flex-col gap-1 text-xs text-text-secondary">
            Snapshot B
            <input className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary tz-mono" value={b} onChange={(e) => setB(e.target.value)} placeholder="dt_snapshot_id" />
          </label>
        </div>

        {compareError && (
          <div style={{ marginBottom: 12 }}>
            <ErrorBlock title="Could not compare snapshots" message={compareError} />
          </div>
        )}

        {!compare ? (
          <EmptyBlock icon={GitCompare} title="No comparison run yet" text="Pick two snapshots and click Compare." />
        ) : (
          <div className="an-stack" style={{ gap: 12 }}>
            <div className="grid gap-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))' }}>
              <AddedRemovedList
                title="Assets added"
                tone="green"
                total={compare.assets_added.total}
                items={compare.assets_added.items}
                render={(i) => i.display_name || i.asset_id}
              />
              <AddedRemovedList
                title="Assets removed"
                tone="red"
                total={compare.assets_removed.total}
                items={compare.assets_removed.items}
                render={(i) => i.display_name || i.asset_id}
              />
              <AddedRemovedList
                title="Relationships added"
                tone="green"
                total={compare.relationships_added.total}
                items={compare.relationships_added.items}
                render={(i) => `${i.rel_type}: ${i.source_id} → ${i.target_id}`}
              />
              <AddedRemovedList
                title="Relationships removed"
                tone="red"
                total={compare.relationships_removed.total}
                items={compare.relationships_removed.items}
                render={(i) => `${i.rel_type}: ${i.source_id} → ${i.target_id}`}
              />
            </div>

            <p className="an-section-title">Changed assets ({compare.assets_changed.total})</p>
            {compare.assets_changed.items.length === 0 ? (
              <p className="an-item-sub">No criticality/lifecycle changes between these two snapshots.</p>
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Asset</th>
                      <th>Criticality</th>
                      <th>Lifecycle status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {compare.assets_changed.items.map((c) => (
                      <tr key={c.asset_id}>
                        <td>{c.display_name || c.asset_id}</td>
                        <td>
                          <Tag>{c.from.criticality ?? '—'}</Tag> &rarr; <Tag tone="amber">{c.to.criticality ?? '—'}</Tag>
                        </td>
                        <td>
                          <Tag>{c.from.lifecycle_status ?? '—'}</Tag> &rarr; <Tag tone="amber">{c.to.lifecycle_status ?? '—'}</Tag>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </Card>
    </div>
  );
}
