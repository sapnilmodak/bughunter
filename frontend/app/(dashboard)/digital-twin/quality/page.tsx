'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Gauge, Info, RefreshCw, ShieldAlert } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { digitalTwinApi, type DtSyncJob } from '@/lib/api/digital-twin';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  StatusDot,
  StripCell,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

/** Renders a quality percentage/number metric, or an explicit UNKNOWN state (never a blank/zero)
 *  when the backend returned `null` — matches siorf.digital_twin.quality's own anti-fabrication
 *  discipline. `note` is the backend's own methodology text for this exact field. */
function QualityMetric({ label, value, unit, note }: { label: string; value: number | null; unit?: string; note: string }) {
  return (
    <div className="tz-card" style={{ padding: 14 }}>
      <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 6 }}>{label}</div>
      {value === null ? (
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
          <span className="tz-tag" data-tone="amber">UNKNOWN</span>
        </div>
      ) : (
        <div style={{ fontSize: 22, fontWeight: 600, color: 'var(--text-primary)' }}>
          {value}
          {unit}
        </div>
      )}
      <p className="tz-strip-sub" style={{ marginTop: 6 }}>{note}</p>
    </div>
  );
}

export default function DigitalTwinQualityPage() {
  const router = useRouter();
  const qc = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [lastSync, setLastSync] = useState<DtSyncJob | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const quality = useQuery({
    queryKey: ['dt', ws, twinId, 'quality'],
    queryFn: () => digitalTwinApi.getQuality(ws, twinId),
    enabled: Boolean(ws && twinId),
  });

  if (!ws || !twinId) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Model Quality & Sync']} title="Model Quality & Synchronization" icon={Gauge} />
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

  const runSync = async () => {
    setSyncing(true);
    setSyncError(null);
    try {
      const job = await digitalTwinApi.triggerSync(ws, twinId);
      setLastSync(job);
      await qc.invalidateQueries({ queryKey: ['dt', ws, twinId] });
      await quality.refetch();
    } catch (e) {
      setSyncError(errMsg(e, 'Sync failed'));
    } finally {
      setSyncing(false);
    }
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Model Quality & Sync']}
        title="Model Quality & Synchronization"
        icon={Gauge}
        subtitle="Every metric below is either a real number derived from existing data, or an explicit UNKNOWN with the backend's own reason — never a fabricated 100% or a silently blank field."
        actions={
          <button type="button" className="tz-btn is-primary" onClick={runSync} disabled={syncing}>
            <RefreshCw className={syncing ? 'animate-spin' : ''} /> {syncing ? 'Syncing…' : 'Trigger new sync'}
          </button>
        }
      />

      {quality.isLoading && <PanelSkeleton rows={6} />}

      {quality.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load quality assessment" message={errMsg(quality.error, 'Unknown error')} onRetry={() => quality.refetch()} />
        </section>
      )}

      {quality.data && (
        <>
          <div className="tz-strip" aria-label="Assessment summary">
            <StripCell label="Scope asset count">{quality.data.scope_asset_count}</StripCell>
            <StripCell label="Methodology version">{quality.data.methodology_version}</StripCell>
            <StripCell label="Computed"><RelTime value={quality.data.computed_at} seconds /></StripCell>
          </div>

          <Card title="Quality metrics" icon={Gauge} sub="Each metric either has a real computed value, or is UNKNOWN by design — see the note under each">
            <div className="grid gap-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
              <QualityMetric label="Asset inventory completeness" value={quality.data.asset_inventory_completeness} unit="%" note={quality.data.methodology.asset_inventory_completeness} />
              <QualityMetric label="Identity completeness" value={quality.data.identity_completeness} unit="%" note={quality.data.methodology.identity_completeness} />
              <QualityMetric label="Network topology completeness" value={quality.data.network_topology_completeness} unit="%" note={quality.data.methodology.network_topology_completeness} />
              <QualityMetric label="Control coverage" value={quality.data.control_coverage_pct} unit="%" note={quality.data.methodology.control_coverage_pct} />
              <QualityMetric label="Evidence completeness" value={quality.data.evidence_completeness} unit="%" note={quality.data.methodology.evidence_completeness} />
              <QualityMetric label="Data freshness" value={quality.data.data_freshness_days} unit=" day(s)" note={quality.data.methodology.data_freshness_days} />
              <QualityMetric label="Source reliability" value={quality.data.source_reliability} note={quality.data.methodology.source_reliability} />
              <QualityMetric label="Conflicting observation rate" value={quality.data.conflicting_observation_rate} note={quality.data.methodology.conflicting_observation_rate} />
            </div>
          </Card>
        </>
      )}

      <Card
        title="Synchronization"
        icon={RefreshCw}
        sub="There is no list-sync-jobs route on this API surface (TwinSyncService.list_syncs exists but is never wired to a router route) — only the result of a sync triggered in this session is shown here, plus any conflicts it found."
      >
        {syncError && (
          <div style={{ marginBottom: 12 }}>
            <ErrorBlock title="Sync failed" message={syncError} />
          </div>
        )}
        {!lastSync ? (
          <EmptyBlock icon={Info} title="No sync triggered yet this session" text="Click 'Trigger new sync' above to load the current graph into this twin's scope and detect any source conflicts." />
        ) : (
          <div className="an-stack" style={{ gap: 12 }}>
            <div className="tz-strip" aria-label="Last sync result">
              <StripCell label="Status"><StatusDot status={lastSync.status} /></StripCell>
              <StripCell label="Entities seen">{lastSync.entities_seen}</StripCell>
              <StripCell label="Relationships seen">{lastSync.relationships_seen}</StripCell>
              <StripCell label="Conflicts found">{lastSync.conflicts_found}</StripCell>
              <StripCell label="Started"><RelTime value={lastSync.started_at} seconds /></StripCell>
              <StripCell label="Finished">{lastSync.finished_at ? <RelTime value={lastSync.finished_at} seconds /> : <span className="tz-muted">-</span>}</StripCell>
            </div>
            {lastSync.error && (
              <div className="an-item" data-sev="high">
                <p className="an-item-sub">Error: {lastSync.error}</p>
              </div>
            )}
            {lastSync.sources_synced.length > 0 && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                {lastSync.sources_synced.map((s) => (
                  <Tag key={s}>{s}</Tag>
                ))}
              </div>
            )}

            <p className="an-section-title">Conflicts ({lastSync.conflicts.length})</p>
            {lastSync.conflicts.length === 0 ? (
              <EmptyBlock icon={ShieldAlert} title="No conflicts detected" text="No two source engines disagreed on a tracked attribute for an in-scope asset during this sync." />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Entity</th>
                      <th>Field</th>
                      <th>Source A</th>
                      <th>Existing value</th>
                      <th>Source B</th>
                      <th>Observed value</th>
                      <th>Resolution</th>
                    </tr>
                  </thead>
                  <tbody>
                    {lastSync.conflicts.map((c) => (
                      <tr key={c.conflict_id}>
                        <td><span className="tz-ellipsis tz-mono" title={c.entity_id}>{c.entity_id}</span></td>
                        <td>{c.field}</td>
                        <td>{c.source_a}</td>
                        <td style={{ maxWidth: 220 }}><span className="tz-ellipsis" title={c.existing_value}>{c.existing_value}</span></td>
                        <td>{c.source_b}</td>
                        <td style={{ maxWidth: 220 }}><span className="tz-ellipsis" title={c.observed_value}>{c.observed_value}</span></td>
                        <td><StatusDot status={c.resolution} /></td>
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
