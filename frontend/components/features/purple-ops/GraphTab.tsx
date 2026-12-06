'use client';

/** Attack paths (Phase 2/3) with the defensive evidence recorded for each step. Coverage never makes a path impossible;
 * "validated coverage" means recent evidence of detection or prevention on that asset, not that the org is safe. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { Panel } from '@/components/console';
import { purpleGraph, purpleOps, type PxCoverageClass, type Row } from '@/lib/api/purple-ops';
import { Empty, H, Loaded, Split, Status, Table, fmt, inputCls } from './kit';

const CLASSES: [PxCoverageClass, string][] = [['detection_gap', 'Paths with detection gaps'], ['insufficient_telemetry', 'Insufficient telemetry'], ['unknown_coverage', 'Unknown coverage'], ['requires_assessment', 'Needs further assessment'], ['validated_coverage', 'Validated coverage']];

/** Asset-level mini-panel: the same /graph/assets/{id} payload shown inline on a path's asset, so "view this asset"
 * from a step does not require leaving the path. */
function AssetPanel({ ws, assetId, onClose }: { ws: string; assetId: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['px', ws, 'graph-asset', assetId], queryFn: () => purpleGraph.getGraphAsset(ws, assetId), enabled: !!ws && !!assetId, retry: false });
  return (
    <section aria-label={`Asset ${assetId}`} className="mt-3 rounded border border-veil/15 p-2">
      <div className="flex items-center justify-between">
        <p className="text-sm font-medium">Asset: <span className="font-mono">{assetId}</span></p>
        <button type="button" className="text-xs text-accent hover:underline" onClick={onClose}>Close</button>
      </div>
      <Loaded q={q}>
        {(a) => (
          <>
            <H>Controls covering this asset</H>
            <Table rowKey="control_id" rows={a.controls} empty="No control registered for this asset." cols={[['Name', (c) => c.name], ['Category', (c) => c.category], ['Health', (c) => <Status v={c.health_status} />], ['Integration', (c) => <Status v={c.integration_status} />]]} />
            <H>Telemetry, last 30 days</H>
            <Table rowKey="category" rows={a.telemetry_last_30_days} empty="No telemetry recorded for this asset in the last 30 days." cols={[['Category', (t) => t.category], ['Events', (t) => t.events], ['Latest', (t) => fmt(t.latest)]]} />
            <H>Validations with recorded evidence</H>
            <Table rowKey="validation_id" rows={a.validations} empty="No completed validation recorded for this asset." cols={[['Scenario', (v) => v.scenario_key], ['Techniques', (v) => v.technique_ids.join(', ') || 'none'], ['Detection', (v) => <Status v={v.detection_status} />], ['Prevention', (v) => <Status v={v.prevention_status} />], ['Ended', (v) => fmt(v.ended_at)]]} />
            <H>Open gaps</H>
            <Table rowKey="gap_id" rows={a.open_gaps} empty="No open gap recorded for this asset." cols={[['Category', (g) => g.category.replace(/_/g, ' ')], ['Technique', (g) => g.technique_id], ['Severity', (g) => <Status v={g.severity} />], ['Status', (g) => <Status v={g.status} />]]} />
          </>
        )}
      </Loaded>
    </section>
  );
}

export function GraphExplorer({ ws }: { ws: string }) {
  const analyses = useQuery({ queryKey: ['px', ws, 'analyses'], queryFn: () => purpleOps.analyses(ws), enabled: !!ws, retry: false });
  const [analysis, setAnalysis] = useState('');
  const [path, setPath] = useState<string | null>(null);
  const [only, setOnly] = useState<PxCoverageClass | ''>('');
  const [assetId, setAssetId] = useState<string | null>(null);
  const overlay = useQuery({ queryKey: ['px', ws, 'graph-analysis', analysis], queryFn: () => purpleGraph.getGraphAnalysis(ws, analysis), enabled: !!ws && !!analysis, retry: false });
  const detail = useQuery({ queryKey: ['px', ws, 'graph-path', analysis, path], queryFn: () => purpleGraph.getGraphPath(ws, analysis, path as string), enabled: !!ws && !!analysis && !!path, retry: false });
  return (
    <Split
      list={
        <Panel title="Attack paths">
          <Loaded q={analyses}>
            {(d) => (!d.items.length ? <Empty>No attack path analysis yet. Run one under <a className="text-accent" href="/reasoning">Attack Path Reasoning</a>.</Empty> : (
              <select aria-label="Attack path analysis" className={`${inputCls} w-full`} value={analysis} onChange={(e) => { setAnalysis(e.target.value); setPath(null); setAssetId(null); }}>
                <option value="">Select an analysis</option>
                {d.items.map((a: Row) => <option key={a.analysis_id} value={a.analysis_id}>{fmt(a.created_at)} by {a.created_by}</option>)}
              </select>
            ))}
          </Loaded>
          {analysis && (
            <Loaded q={overlay}>
              {(o) => (
                <>
                  <ul className="my-2 flex flex-wrap gap-2 text-xs" aria-label="Coverage classes">
                    {CLASSES.map(([k, label]) => <li key={k}><button type="button" aria-pressed={only === k} onClick={() => setOnly(only === k ? '' : k)} className={`rounded border px-2 py-1 ${only === k ? 'border-accent/70' : 'border-veil/15'}`}>{label} ({o.counts[k]})</button></li>)}
                  </ul>
                  <Table rowKey="path_id" rows={o.items.filter((p: Row) => !only || p.classification === only)} selected={path} onSelect={(r) => { setPath(r.path_id); setAssetId(null); }} empty="No path in this class." cols={[['Entry', (p) => p.entry], ['Goal', (p) => p.goal], ['Score', (p) => p.score], ['Defensive coverage', (p) => <Status v={p.classification} />]]} />
                  <p className="mt-1 text-xs text-text-secondary">{o.classified} of {o.total_paths} paths classified.</p>
                </>
              )}
            </Loaded>
          )}
        </Panel>
      }
      detail={!path ? <GlassCard><Empty>Select a path to inspect each step.</Empty></GlassCard> : (
        <Panel title="Steps">
          <Loaded q={detail}>
            {(p) => (
              <>
                <p className="text-sm"><Status v={p.classification} /></p>
                <p className="text-xs text-text-secondary">{p.note}</p>
                {p.steps.map((s: Row) => (
                  <section key={s.index} aria-label={`Step ${s.index + 1}`} className="mt-3 border-t border-veil/10 pt-2">
                    <p className="text-sm">
                      {s.index + 1}. {s.label} <Status v={s.classification} />
                      {s.asset_id && (
                        <button type="button" className="ml-2 text-xs text-accent hover:underline" onClick={() => setAssetId(assetId === s.asset_id ? null : s.asset_id)}>
                          {assetId === s.asset_id ? 'hide asset' : 'view asset'}
                        </button>
                      )}
                    </p>
                    <p className="text-xs">Techniques: {s.techniques.length ? s.techniques.map((t: Row) => `${t.technique_id} (${t.status.replace(/_/g, ' ').toLowerCase()})`).join(', ') : 'none recorded'}</p>
                    <p className="text-xs">Controls on the asset: {s.controls.length ? s.controls.map((c: Row) => c.name).join(', ') : 'none registered'}</p>
                    <p className="text-xs">Telemetry, 30 days: {s.telemetry.length ? s.telemetry.map((t: Row) => `${t.category} ${t.events}`).join(', ') : 'none'}</p>
                    <p className="text-xs">Evidence: {s.validations.length ? `${s.validations.length} validation(s)` : 'no validation'}</p>
                    {s.open_gaps.length > 0 && <><H>Open gaps</H><Table rowKey="gap_id" rows={s.open_gaps} cols={[['Category', (g) => g.category.replace(/_/g, ' ')], ['Severity', (g) => <Status v={g.severity} />], ['Status', (g) => <Status v={g.status} />]]} /></>}
                    {assetId && s.asset_id === assetId && <AssetPanel ws={ws} assetId={assetId} onClose={() => setAssetId(null)} />}
                  </section>
                ))}
              </>
            )}
          </Loaded>
        </Panel>
      )}
    />
  );
}
