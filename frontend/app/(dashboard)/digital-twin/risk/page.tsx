'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, AlertTriangle, GitBranch, Info, LineChart, Shield, TrendingUp } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  DT_FORECAST_METRICS,
  type DtForecast,
  type DtForecastMetric,
  type DtPropagationResult,
  type DtRiskAssessment,
  type DtTwin,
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

const METRIC_LABELS: Record<DtForecastMetric, string> = {
  control_coverage_pct: 'Control coverage %',
  risk_score: 'Risk score (mixed across entities)',
  exposure_count: 'Exposure count (cumulative)',
  vulnerability_count: 'Vulnerability count',
  identity_privilege_count: 'Identity privilege count',
};

/** Only entity_kind='asset' has real twin-scoped risk/propagation facts wired in this deployment
 *  (siorf/digital_twin/twin_risk.py SUPPORTED_ENTITY_KINDS / propagation.py SUPPORTED_SOURCE_KINDS) —
 *  the picker only offers what the backend can actually score, rather than inviting a guaranteed 422. */
const SUPPORTED_ENTITY_KINDS = ['asset'] as const;

function pct(v: number): string {
  return `${Math.round(v * 100)}%`;
}

export default function DigitalTwinRiskPage() {
  const qc = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');

  useEffect(() => {
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [ws, wsList]);

  const pickWs = (v: string) => { setWs(v); setTwinId(''); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };

  const models = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws),
    enabled: Boolean(ws),
  });
  useEffect(() => {
    if (!twinId && models.data?.items?.length) setTwinId(models.data.items[0].twin_id);
  }, [twinId, models.data]);

  // ---- single-entity risk assessment ----
  const [entityKind, setEntityKind] = useState<string>('asset');
  const [entityId, setEntityId] = useState('');
  const [assessedEntityId, setAssessedEntityId] = useState<string | null>(null);

  const assess = useMutation({
    mutationFn: () => digitalTwinApi.getRisk(ws, twinId, entityKind, entityId.trim()),
    onSuccess: (_d, _v) => setAssessedEntityId(entityId.trim()),
  });

  // ---- trends ----
  const trends = useQuery({
    queryKey: ['dt', ws, twinId, 'risk-trends'],
    queryFn: () => digitalTwinApi.getRiskTrends(ws, twinId, 50),
    enabled: Boolean(ws && twinId),
  });

  // ---- propagation ----
  const [propSourceKind, setPropSourceKind] = useState('asset');
  const [propSourceId, setPropSourceId] = useState('');
  const [attenuation, setAttenuation] = useState(0.5);
  const [maxHops, setMaxHops] = useState(3);

  const propagate = useMutation({
    mutationFn: () =>
      digitalTwinApi.propagateRisk(ws, twinId, {
        source_entity_kind: propSourceKind,
        source_entity_id: propSourceId.trim(),
        attenuation_factor: attenuation,
        max_hops: maxHops,
      }),
  });

  // ---- forecasting ----
  const [metric, setMetric] = useState<DtForecastMetric>('control_coverage_pct');
  const forecasts = useQuery({
    queryKey: ['dt', ws, twinId, 'forecasts'],
    queryFn: () => digitalTwinApi.listForecasts(ws, twinId, 25),
    enabled: Boolean(ws && twinId),
  });
  const createForecast = useMutation({
    mutationFn: (m: DtForecastMetric) => digitalTwinApi.createForecast(ws, twinId, m),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dt', ws, twinId, 'forecasts'] }),
  });

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'Predictive Risk Intelligence']}
        title="Predictive Risk Intelligence"
        icon={TrendingUp}
        subtitle="Explainable, factor-level risk scoring for a single twin-scoped entity, bounded risk propagation across the asset graph, and honestly-labeled security posture forecasting — every 'unavailable' state here is a real one the backend returned, never hidden."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select
              aria-label="Workspace"
              value={ws}
              onChange={(e) => pickWs(e.target.value)}
              className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
            >
              {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Risk intelligence workflow"
        steps={[
          { label: 'Assess', hint: 'Score one entity with the real factor breakdown', icon: Shield },
          { label: 'Propagate', hint: 'Bounded BFS from a source entity, attenuated per hop', icon: GitBranch },
          { label: 'Forecast', hint: 'Linear trend + backtest over a real time series', icon: LineChart },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Info} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && (
        <Card title="Digital twin model" icon={Shield} sub="Risk is always scoped to one digital twin model">
          {models.isLoading ? (
            <PanelSkeleton rows={2} title={false} />
          ) : models.isError ? (
            <ErrorBlock title="Could not load digital twin models" message={errMsg(models.error, 'Unknown error')} onRetry={() => models.refetch()} />
          ) : !models.data?.items?.length ? (
            <EmptyBlock icon={Info} title="No digital twin models in this workspace" text="Create one from the Digital Twin registry first." />
          ) : (
            <label className="flex items-center gap-2 text-sm text-text-secondary">Model
              <select
                aria-label="Digital twin model"
                value={twinId}
                onChange={(e) => setTwinId(e.target.value)}
                className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
              >
                {models.data.items.map((t: DtTwin) => <option key={t.twin_id} value={t.twin_id}>{t.name} ({t.twin_type})</option>)}
              </select>
            </label>
          )}
        </Card>
      )}

      {ws && twinId && (
        <>
          {/* ---- single-entity risk assessment ---- */}
          <Card title="Single-entity risk assessment" icon={Shield} sub="Reuses the same explainable, completeness-aware scoring methodology as Phase 1 findings/assets">
            <form
              className="an-opts"
              style={{ gridTemplateColumns: 'repeat(3, minmax(0,1fr)) auto', alignItems: 'end' }}
              onSubmit={(e) => { e.preventDefault(); if (entityId.trim()) assess.mutate(); }}
            >
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Entity kind
                <select value={entityKind} onChange={(e) => setEntityKind(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                  {SUPPORTED_ENTITY_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary" style={{ gridColumn: 'span 2' }}>Entity id
                <input
                  type="text"
                  value={entityId}
                  onChange={(e) => setEntityId(e.target.value)}
                  placeholder="asset_id"
                  aria-label="Entity id"
                  className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
                />
              </label>
              <button type="submit" className="tz-btn" disabled={!entityId.trim() || assess.isPending}>
                {assess.isPending ? 'Assessing…' : 'Assess risk'}
              </button>
            </form>

            {assess.isError && <ErrorBlock title="Could not assess this entity" message={errMsg(assess.error, 'Unknown error')} />}

            {assess.data && (
              <RiskAssessmentResult assessment={assess.data} entityId={assessedEntityId} />
            )}
          </Card>

          {/* ---- trends ---- */}
          <Card title="Risk trends" icon={Activity} sub="Real time-series over this twin's scored dt_risk_assessments history (mixed across entities)">
            {trends.isLoading ? (
              <PanelSkeleton rows={3} title={false} />
            ) : trends.isError ? (
              <ErrorBlock title="Could not load risk trends" message={errMsg(trends.error, 'Unknown error')} onRetry={() => trends.refetch()} />
            ) : trends.data?.status === 'insufficient_data' ? (
              <EmptyBlock
                icon={Info}
                title="Insufficient data"
                text={`${trends.data.reason} (sample_count=${trends.data.sample_count}, minimum_required=${trends.data.minimum_required}). Run more assessments on this twin to build a real trend.`}
              />
            ) : trends.data ? (
              <div className="an-stack" style={{ gap: 10 }}>
                <div className="tz-strip" aria-label="Trend summary">
                  <div className="tz-strip-cell"><span className="tz-strip-label">Samples</span><b>{trends.data.sample_count}</b></div>
                  <div className="tz-strip-cell"><span className="tz-strip-label">Delta</span><b>{trends.data.delta}</b></div>
                  <div className="tz-strip-cell"><span className="tz-strip-label">Direction</span><Tag tone={trends.data.direction === 'up' ? 'red' : trends.data.direction === 'down' ? 'green' : undefined}>{trends.data.direction}</Tag></div>
                </div>
                <div className="an-table-wrap">
                  <table className="tz-table is-min-640">
                    <thead><tr><th>Computed</th><th>Entity kind</th><th>Entity id</th><th>Score</th><th>Level</th></tr></thead>
                    <tbody>
                      {trends.data.series.map((s, i) => (
                        <tr key={i} className="tz-row">
                          <td><RelTime value={s.computed_at} seconds /></td>
                          <td>{s.entity_kind}</td>
                          <td><span className="tz-ellipsis tz-mono" title={s.entity_id}>{s.entity_id}</span></td>
                          <td>{s.score}</td>
                          <td><Tag>{s.level}</Tag></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ) : null}
          </Card>

          {/* ---- propagation ---- */}
          <Card title="Risk propagation" icon={GitBranch} sub="Bounded BFS over the asset relationship graph; a node is reached once, at its shortest hop distance (no double-counting)">
            <form
              className="an-opts"
              style={{ gridTemplateColumns: 'repeat(4, minmax(0,1fr)) auto', alignItems: 'end' }}
              onSubmit={(e) => { e.preventDefault(); if (propSourceId.trim()) propagate.mutate(); }}
            >
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Source kind
                <select value={propSourceKind} onChange={(e) => setPropSourceKind(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                  {SUPPORTED_ENTITY_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Source entity id
                <input type="text" value={propSourceId} onChange={(e) => setPropSourceId(e.target.value)} placeholder="asset_id" aria-label="Source entity id" className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary" />
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Attenuation (0.01-1.0)
                <input type="number" min={0.01} max={1} step={0.01} value={attenuation} onChange={(e) => setAttenuation(Number(e.target.value))} aria-label="Attenuation factor" className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary" />
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Max hops (1-10)
                <input type="number" min={1} max={10} step={1} value={maxHops} onChange={(e) => setMaxHops(Number(e.target.value))} aria-label="Max hops" className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary" />
              </label>
              <button type="submit" className="tz-btn" disabled={!propSourceId.trim() || propagate.isPending}>
                {propagate.isPending ? 'Propagating…' : 'Propagate'}
              </button>
            </form>

            {propagate.isError && <ErrorBlock title="Could not propagate risk" message={errMsg(propagate.error, 'Unknown error')} />}
            {propagate.data && <PropagationResult result={propagate.data} />}
          </Card>

          {/* ---- forecasting ---- */}
          <Card title="Security posture forecasting" icon={LineChart} sub="Simple linear-trend extrapolation with a real backtest — honestly labeled, not a sophisticated model">
            <form
              className="an-opts"
              style={{ gridTemplateColumns: 'minmax(0,1fr) auto', alignItems: 'end' }}
              onSubmit={(e) => { e.preventDefault(); createForecast.mutate(metric); }}
            >
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Metric
                <select value={metric} onChange={(e) => setMetric(e.target.value as DtForecastMetric)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                  {DT_FORECAST_METRICS.map((m) => <option key={m} value={m}>{METRIC_LABELS[m]}</option>)}
                </select>
              </label>
              <button type="submit" className="tz-btn" disabled={createForecast.isPending}>
                {createForecast.isPending ? 'Forecasting…' : 'Run forecast'}
              </button>
            </form>

            {createForecast.isError && <ErrorBlock title="Could not run this forecast" message={errMsg(createForecast.error, 'Unknown error')} />}
            {createForecast.data && <ForecastResult forecast={createForecast.data} />}

            <p className="an-section-title" style={{ marginTop: 14 }}>Forecast history</p>
            {forecasts.isLoading ? (
              <PanelSkeleton rows={3} title={false} />
            ) : forecasts.isError ? (
              <ErrorBlock title="Could not load forecast history" message={errMsg(forecasts.error, 'Unknown error')} onRetry={() => forecasts.refetch()} />
            ) : !forecasts.data?.length ? (
              <EmptyBlock icon={LineChart} title="No forecasts run yet for this twin" />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead><tr><th>Metric</th><th>Status</th><th>Samples</th><th>Forecast value</th><th>Backtest</th><th>Computed</th></tr></thead>
                  <tbody>
                    {forecasts.data.map((f) => (
                      <tr key={f.forecast_id} className="tz-row">
                        <td>{METRIC_LABELS[f.metric as DtForecastMetric] ?? f.metric}</td>
                        <td><Tag tone={f.status === 'insufficient_data' ? 'amber' : 'green'}>{f.status === 'insufficient_data' ? 'insufficient data' : 'forecast'}</Tag></td>
                        <td>{f.sample_count}</td>
                        <td>{f.forecast_value ?? <span className="tz-muted">-</span>}</td>
                        <td>{f.backtest_summary ? `${f.backtest_summary.pct_error ?? '?'}% error` : <span className="tz-muted">-</span>}</td>
                        <td><RelTime value={f.computed_at} seconds /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}

function RiskAssessmentResult({ assessment, entityId }: { assessment: DtRiskAssessment; entityId: string | null }) {
  const SEV_TONE: Record<string, 'red' | 'amber' | undefined> = { critical: 'red', high: 'red', medium: 'amber', low: undefined, info: undefined };
  return (
    <div className="an-stack" style={{ gap: 10, marginTop: 14 }}>
      <div className="tz-strip" aria-label="Risk summary">
        <div className="tz-strip-cell"><span className="tz-strip-label">Entity</span><b className="tz-ellipsis" title={entityId ?? ''}>{entityId}</b></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Score</span><b>{assessment.score ?? <span className="tz-muted">unscored</span>}</b></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Level</span><Tag tone={SEV_TONE[assessment.level]}>{assessment.level}</Tag></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Completeness</span><b>{pct(assessment.completeness)}</b></div>
      </div>
      {assessment.control_coverage_note && (
        <p className="an-item-sub" style={{ fontSize: 12 }}><Info className="inline h-3 w-3" aria-hidden /> {assessment.control_coverage_note}</p>
      )}
      <p className="an-section-title">Factor breakdown (explainable calculation)</p>
      <div className="an-table-wrap">
        <table className="tz-table is-min-640">
          <thead><tr><th>Factor</th><th>Raw value</th><th>Normalized</th><th>Weight</th><th>Contribution</th><th>Basis</th></tr></thead>
          <tbody>
            {assessment.factors.map((f) => (
              <tr key={f.factor} className="tz-row" data-sev={f.missing ? undefined : undefined}>
                <td>{f.factor.replace(/_/g, ' ')}</td>
                <td>{f.missing ? <Tag tone="amber">missing</Tag> : f.raw_value}</td>
                <td>{f.normalized !== null ? f.normalized.toFixed(2) : <span className="tz-muted">-</span>}</td>
                <td>{f.weight}</td>
                <td>{f.contribution !== null ? f.contribution : <span className="tz-muted">-</span>}</td>
                <td style={{ fontSize: 12, maxWidth: 360 }}>{f.basis}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PropagationResult({ result }: { result: DtPropagationResult }) {
  if (result.status === 'insufficient_data') {
    return <EmptyBlock icon={Info} title="Insufficient data" text={result.reason} />;
  }
  return (
    <div className="an-stack" style={{ gap: 10, marginTop: 14 }}>
      <div className="tz-strip" aria-label="Propagation summary">
        <div className="tz-strip-cell"><span className="tz-strip-label">Source score</span><b>{result.source_score}</b></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Affected entities</span><b>{result.results.length}</b></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Cycles detected</span><Tag tone={result.cycles_detected > 0 ? 'amber' : 'green'}>{result.cycles_detected}</Tag></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Attenuation / max hops</span><b>{result.attenuation_factor} / {result.max_hops}</b></div>
      </div>
      {result.results.length === 0 ? (
        <EmptyBlock icon={GitBranch} title="No entities reached" text="This source has no connected entities within the configured max_hops." />
      ) : (
        <div className="an-table-wrap">
          <table className="tz-table is-min-640">
            <thead><tr><th>Entity</th><th>Propagated score</th><th>Hop distance</th><th>Paths contributing</th></tr></thead>
            <tbody>
              {result.results.map((r) => (
                <tr key={r.entity_id} className="tz-row">
                  <td><span className="tz-ellipsis tz-mono" title={r.entity_id}>{r.entity_id}</span></td>
                  <td>{r.propagated_score}</td>
                  <td>{r.hop_distance}</td>
                  <td>{r.paths_contributing.length ? r.paths_contributing.join(', ') : <span className="tz-muted">-</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function ForecastResult({ forecast }: { forecast: DtForecast }) {
  if (forecast.status === 'insufficient_data') {
    return (
      <EmptyBlock
        icon={Info}
        title="Insufficient data"
        text={`${forecast.reason ?? 'Not enough real samples to forecast.'} Real sample_count=${forecast.sample_count}.`}
      />
    );
  }
  return (
    <div className="an-stack" style={{ gap: 10, marginTop: 14 }}>
      <div className="tz-strip" aria-label="Forecast summary">
        <div className="tz-strip-cell"><span className="tz-strip-label">Forecast value</span><b>{forecast.forecast_value}</b></div>
        <div className="tz-strip-cell"><span className="tz-strip-label">Samples</span><b>{forecast.sample_count}</b></div>
        {forecast.confidence_interval && (
          <div className="tz-strip-cell"><span className="tz-strip-label">~95% interval (approx.)</span><b>{forecast.confidence_interval.lower} – {forecast.confidence_interval.upper}</b></div>
        )}
      </div>
      {forecast.source && <p className="an-item-sub" style={{ fontSize: 12 }}>Source: {forecast.source}</p>}
      {forecast.backtest_summary && (
        <>
          <p className="an-section-title">Backtest (held-out last point)</p>
          <dl className="tz-kv">
            <dt>Predicted</dt><dd>{forecast.backtest_summary.predicted}</dd>
            <dt>Actual</dt><dd>{forecast.backtest_summary.actual}</dd>
            <dt>Absolute error</dt><dd>{forecast.backtest_summary.abs_error}</dd>
            <dt>Percent error</dt><dd>{forecast.backtest_summary.pct_error ?? <span className="tz-muted">n/a</span>}</dd>
          </dl>
        </>
      )}
      <p className="an-item-sub" style={{ fontSize: 11 }}>
        <AlertTriangle className="inline h-3 w-3" aria-hidden /> Confidence interval is approximate (forecast ± 1.96 × residual std error), not a rigorous prediction interval.
      </p>
    </div>
  );
}
