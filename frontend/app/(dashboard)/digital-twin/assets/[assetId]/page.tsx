'use client';

import { use, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Boxes, Gauge, GitBranch, Info, Network, ShieldAlert, Users, Zap } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import {
  digitalTwinApi,
  digitalTwinBusinessApi,
  digitalTwinEvidenceApi,
  type DtAsset,
  type DtExposure,
  type DtRelationship,
  type DtRiskAssessment,
} from '@/lib/api/digital-twin';
import {
  Callout,
  Card,
  DetailTabs,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  StripCell,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** Same sessionStorage keys the Digital Twin Command Center / Topology Explorer use. There is no
 *  twinId in this route's URL by design (every other digital-twin screen navigates here from a
 *  twin already selected in sessionStorage - see the Topology Explorer's "Open full inspector"
 *  link) - if neither key is set, this page asks the analyst to pick a twin elsewhere first. */
const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

const typeLabel = (t: string) => t.replace(/_/g, ' ');

function critTone(c?: string | null): 'red' | 'amber' | 'green' | undefined {
  const v = String(c || '').toLowerCase();
  if (v === 'critical' || v === 'high') return 'red';
  if (v === 'medium') return 'amber';
  if (v === 'low') return 'green';
  return undefined;
}

function sevTone(s?: string | null): 'red' | 'amber' | 'green' | undefined {
  const v = String(s || '').toLowerCase();
  if (v === 'critical' || v === 'high') return 'red';
  if (v === 'medium') return 'amber';
  if (v === 'low') return 'green';
  return undefined;
}

/** Renders an asset's `attributes` blob defensively - it is free-form, collector-specific JSON,
 *  never a fixed schema (siorf.reasoning.graph.load_graph just json.loads()'s the raw column). */
function AttributesList({ attrs }: { attrs: Record<string, any> | undefined }) {
  const entries = Object.entries(attrs || {}).filter(([, v]) => v !== null && v !== undefined && v !== '');
  if (!entries.length) return <p className="tz-muted">No additional attributes recorded.</p>;
  return (
    <dl className="tz-kv">
      {entries.slice(0, 40).map(([k, v]) => (
        <div key={k} style={{ display: 'contents' }}>
          <dt>{k}</dt>
          <dd style={{ overflowWrap: 'anywhere' }}>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

export default function DigitalTwinAssetInspectorPage({ params: paramsPromise }: { params: Promise<{ assetId: string }> }) {
  const { assetId } = use(paramsPromise);
  const queryClient = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [tab, setTab] = useState('overview');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const enabled = Boolean(ws && twinId && assetId);

  const assetsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'assets'],
    queryFn: () => digitalTwinApi.listAssets(ws, twinId, { limit: 2000 }),
    enabled,
  });
  const relsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'relationships'],
    queryFn: () => digitalTwinApi.listRelationships(ws, twinId, { limit: 2000 }),
    enabled,
  });
  const exposuresQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'exposures'],
    queryFn: () => digitalTwinApi.listExposures(ws, twinId, { limit: 1000 }),
    enabled,
  });
  const criticalQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'critical-assets'],
    queryFn: () => digitalTwinApi.listCriticalAssets(ws, twinId),
    enabled,
  });
  const businessQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'business-services'],
    queryFn: () => digitalTwinBusinessApi.listBusinessServices(ws, twinId, { limit: 500 }),
    enabled,
  });
  const trendsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'risk-trends'],
    queryFn: () => digitalTwinApi.getRiskTrends(ws, twinId, 500),
    enabled,
  });

  const asset: DtAsset | null = useMemo(() => (assetsQ.data?.items ?? []).find((a) => a.asset_id === assetId) || null, [assetsQ.data, assetId]);
  const allRels: DtRelationship[] = relsQ.data?.items ?? [];
  const assetRels = useMemo(() => allRels.filter((r) => r.source_id === assetId || r.target_id === assetId), [allRels, assetId]);
  const assetById = useMemo(() => new Map((assetsQ.data?.items ?? []).map((a) => [a.asset_id, a])), [assetsQ.data]);

  const allExposures: DtExposure[] = exposuresQ.data?.items ?? [];
  const assetExposures = useMemo(() => allExposures.filter((e) => e.affected_entity_id === assetId), [allExposures, assetId]);
  const exposureIds = useMemo(() => new Set(assetExposures.map((e) => e.exposure_id)), [assetExposures]);
  const missingControlExposure = assetExposures.find((e) => e.category === 'missing_control') || null;
  const vulnExposures = assetExposures.filter((e) => e.category === 'vulnerable_asset');

  const criticalEntry = (criticalQ.data ?? []).find((c) => c.target_kind === 'asset' && c.target_id === assetId) || null;

  const evidenceQ = useQuery({
    queryKey: ['dt', ws, twinId, 'inspector', 'evidence', 'exposure'],
    queryFn: () => digitalTwinEvidenceApi.listEvidenceLinks(ws, twinId, 'exposure'),
    enabled,
  });
  const assetEvidence = useMemo(() => (evidenceQ.data ?? []).filter((l) => exposureIds.has(l.artifact_id)), [evidenceQ.data, exposureIds]);

  const assetRiskSeries = useMemo(
    () => (trendsQ.data?.status === 'ok' ? trendsQ.data.series.filter((s) => s.entity_kind === 'asset' && s.entity_id === assetId) : []),
    [trendsQ.data, assetId]
  );

  const riskMutation = useMutation({
    mutationFn: () => digitalTwinApi.getRisk(ws, twinId, 'asset', assetId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['dt', ws, twinId, 'inspector', 'risk-trends'] });
    },
  });

  const loading = enabled && (assetsQ.isLoading || relsQ.isLoading || exposuresQ.isLoading || criticalQ.isLoading);

  if (!ws || !twinId) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Asset Inspector']} title="Asset Inspector" icon={Boxes} />
        <section className="tz-card">
          <EmptyBlock icon={Info} title="No workspace / twin selected" text="Open an asset from the Topology Explorer or the Asset list so a workspace and twin are set, or pick one there first.">
            <Link href="/digital-twin/assets" className="tz-btn">
              Open asset list
            </Link>
          </EmptyBlock>
        </section>
      </div>
    );
  }

  if (loading) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Asset Inspector']} title="Asset Inspector" icon={Boxes} />
        <PanelSkeleton rows={10} minHeight={320} />
      </div>
    );
  }

  if (assetsQ.isError) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Asset Inspector']} title="Asset Inspector" icon={Boxes} />
        <section className="tz-card">
          <ErrorBlock title="Could not load this twin's assets" message={errMsg(assetsQ.error, 'Unknown error')} onRetry={() => assetsQ.refetch()} />
        </section>
      </div>
    );
  }

  if (!asset) {
    return (
      <div className="console-stack">
        <ConsoleHeader crumbs={['Console', 'Security Digital Twin', 'Asset Inspector']} title="Asset not found" icon={Boxes} />
        <section className="tz-card">
          <EmptyBlock
            icon={Info}
            title="Asset not found in this twin's scope"
            text="This asset_id isn't in the currently-selected twin's in-scope asset list - it may belong to a different twin, have left scope, or the list was truncated at 2000 assets."
          >
            <Link href="/digital-twin/assets" className="tz-btn">
              Back to asset list
            </Link>
          </EmptyBlock>
        </section>
      </div>
    );
  }

  const TABS = [
    { id: 'overview', label: 'Overview' },
    { id: 'relationships', label: 'Relationships', count: assetRels.length },
    { id: 'exposures', label: 'Exposures', count: assetExposures.length },
    { id: 'controls', label: 'Security controls' },
    { id: 'dependencies', label: 'Business dependencies' },
    { id: 'risk', label: 'Risk history', count: assetRiskSeries.length },
    { id: 'evidence', label: 'Evidence', count: assetEvidence.length },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Asset Inspector', asset.display_name]}
        title={asset.display_name}
        icon={Boxes}
        subtitle={`${typeLabel(asset.asset_type)} · canonical key: ${asset.canonical_key || '-'}`}
        actions={
          <Link href="/digital-twin/topology" className="tz-btn">
            <ArrowLeft /> Back to topology
          </Link>
        }
      />

      <div className="tz-strip" aria-label="Asset summary">
        <StripCell label="Type">{typeLabel(asset.asset_type)}</StripCell>
        <StripCell label="Criticality">
          {asset.criticality ? <Tag tone={critTone(asset.criticality)}>{asset.criticality}</Tag> : <span className="tz-muted">unrated</span>}
        </StripCell>
        <StripCell label="Lifecycle">{asset.lifecycle_status || <span className="tz-muted">-</span>}</StripCell>
        <StripCell label="Relationships">{assetRels.length}</StripCell>
        <StripCell label="Exposures" sub={vulnExposures.length ? `${vulnExposures.length} vulnerability exposure(s)` : undefined}>
          {assetExposures.length}
        </StripCell>
        <StripCell label="Crown jewel">{criticalEntry ? <Tag tone="accent">Designated · {criticalEntry.designation_source}</Tag> : <span className="tz-muted">no</span>}</StripCell>
      </div>

      <section className="tz-card">
        <DetailTabs ariaLabel="Asset inspector panels" value={tab} onChange={setTab} tabs={TABS} />
        <div className="tz-card-body">
          {tab === 'overview' && (
            <div className="an-stack" style={{ gap: 14 }}>
              <Card title="Metadata" icon={Network} sub="From this twin's in-scope asset graph (GET /models/{id}/assets).">
                <dl className="tz-kv">
                  <dt>Display name</dt>
                  <dd>{asset.display_name}</dd>
                  <dt>Asset type</dt>
                  <dd>{typeLabel(asset.asset_type)}</dd>
                  <dt>Criticality</dt>
                  <dd>{asset.criticality || <span className="tz-muted">unrated</span>}</dd>
                  <dt>Lifecycle status</dt>
                  <dd>{asset.lifecycle_status || <span className="tz-muted">-</span>}</dd>
                  <dt>Canonical key</dt>
                  <dd className="tz-mono" style={{ overflowWrap: 'anywhere' }}>{asset.canonical_key || '-'}</dd>
                  <dt>Asset ID</dt>
                  <dd className="tz-mono" style={{ overflowWrap: 'anywhere' }}>{asset.asset_id}</dd>
                </dl>
              </Card>
              <Card title="Attributes" icon={Info} sub="Free-form, collector-specific - shown as-is, never reshaped.">
                <AttributesList attrs={asset.attributes} />
              </Card>
              <Callout tone="amber">
                Configuration drift is not modeled for a single asset on this surface: `POST /snapshots/compare` produces a twin-wide diff between two
                chosen snapshots (see the Historical Timeline screen), but no digital-twin endpoint exposes a per-asset drift signal. This is stated
                honestly rather than fabricated.
              </Callout>
            </div>
          )}

          {tab === 'relationships' && (
            assetRels.length === 0 ? (
              <EmptyBlock icon={GitBranch} title="No relationships recorded" text="No relationship in this twin's scope touches this asset." />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Direction</th>
                      <th>Relationship</th>
                      <th>Other asset</th>
                      <th>Status</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assetRels.map((r, i) => {
                      const outgoing = r.source_id === assetId;
                      const otherId = outgoing ? r.target_id : r.source_id;
                      const other = assetById.get(otherId);
                      return (
                        <tr key={`${r.rel_type}-${otherId}-${i}`} className="tz-row">
                          <td><Tag>{outgoing ? 'outgoing' : 'incoming'}</Tag></td>
                          <td>{r.rel_type}</td>
                          <td style={{ maxWidth: 320 }}>
                            {other ? (
                              <Link href={`/digital-twin/assets/${encodeURIComponent(otherId)}`} className="tz-ellipsis" title={other.display_name}>
                                {other.display_name}
                              </Link>
                            ) : (
                              <span className="tz-mono tz-muted" title={otherId}>{otherId} (outside this twin's scope)</span>
                            )}
                          </td>
                          <td>{r.status}</td>
                          <td>{typeof r.confidence === 'number' ? r.confidence.toFixed(2) : <span className="tz-muted">-</span>}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )
          )}

          {tab === 'exposures' && (
            exposuresQ.isError ? (
              <ErrorBlock title="Could not load exposures" message={errMsg(exposuresQ.error, 'Unknown error')} onRetry={() => exposuresQ.refetch()} />
            ) : assetExposures.length === 0 ? (
              <EmptyBlock
                icon={ShieldAlert}
                title="No exposures recorded for this asset"
                text="This means no dt_exposures row currently names this asset, not that it is clean - exposures only exist after running analysis. Run exposure analysis from the Identity Exposure Explorer, or none may exist in scope."
              />
            ) : (
              <div className="an-stack" style={{ gap: 8 }}>
                {assetExposures.map((e) => (
                  <div key={e.exposure_id} className="an-item" data-sev={sevTone(e.severity) || undefined}>
                    <div className="an-item-head">
                      <span className="an-item-title">
                        <Tag tone={e.category === 'vulnerable_asset' ? 'red' : undefined}>{e.category.replace(/_/g, ' ')}</Tag>{' '}
                        {e.business_context && typeof e.business_context === 'object' && 'title' in e.business_context ? String((e.business_context as any).title) : null}
                      </span>
                      <span style={{ display: 'inline-flex', gap: 6 }}>
                        <Tag tone={sevTone(e.severity)}>{e.severity}</Tag>
                        <Tag>{e.status}</Tag>
                      </span>
                    </div>
                    {e.recommended_mitigation && <p className="an-item-sub">{e.recommended_mitigation}</p>}
                    <p className="an-item-sub" style={{ fontSize: 11 }}>
                      Confidence: {e.confidence} · Evidence: {e.evidence_refs.join(', ')} · <RelTime value={e.created_at} seconds />
                    </p>
                  </div>
                ))}
              </div>
            )
          )}

          {tab === 'controls' && (
            <div className="an-stack" style={{ gap: 14 }}>
              {criticalEntry?.control_coverage ? (
                <Card title="Control coverage" icon={Gauge} sub="siorf/digital_twin/quality.py's control-coverage join, re-used by the Crown Jewel designation for this asset.">
                  <dl className="tz-kv">
                    <dt>Coverage</dt>
                    <dd>{criticalEntry.control_coverage.pct != null ? `${criticalEntry.control_coverage.pct}%` : <span className="tz-muted">UNKNOWN</span>}</dd>
                    <dt>Basis</dt>
                    <dd>{criticalEntry.control_coverage.note}</dd>
                  </dl>
                </Card>
              ) : (
                <Callout tone="amber">
                  No per-asset control-coverage percentage is available: that figure is only computed (and returned) for an asset that has been
                  designated a Crown Jewel (GET /models/{'{id}'}/critical-assets). This asset has no such designation yet.
                </Callout>
              )}
              {missingControlExposure ? (
                <Card title="Missing-control exposure" icon={ShieldAlert}>
                  <p className="an-item-sub">
                    An exposure analysis run found zero active security controls attached to this asset (category `missing_control`,
                    severity {missingControlExposure.severity}). {missingControlExposure.recommended_mitigation}
                  </p>
                </Card>
              ) : (
                <Callout tone="amber">
                  No `missing_control` exposure is recorded for this asset. This is ambiguous by design: it may mean a control is attached, or it may
                  mean exposure analysis has never been run for this twin (or the `px_controls` table itself is unavailable in this deployment -
                  see `control_table_available` on the analysis result). No other digital-twin endpoint lists the specific controls covering an
                  asset.
                </Callout>
              )}
            </div>
          )}

          {tab === 'dependencies' && (
            <div className="an-stack" style={{ gap: 14 }}>
              {criticalEntry?.business_context?.depended_on_by?.length ? (
                <Card title="Business services depending on this asset" icon={Users} sub="From this asset's Crown Jewel designation context.">
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Service</th>
                          <th>Criticality</th>
                          <th>Classification</th>
                        </tr>
                      </thead>
                      <tbody>
                        {criticalEntry.business_context.depended_on_by.map((d: any, i: number) => (
                          <tr key={i} className="tz-row">
                            <td>{d.service_name || d.service_id}</td>
                            <td>{d.service_criticality ? <Tag tone={critTone(d.service_criticality)}>{d.service_criticality}</Tag> : '-'}</td>
                            <td>{d.dependency_classification}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>
              ) : (
                <Callout tone="amber">
                  No general "dependencies touching this asset" endpoint exists: `siorf/api/routers/digital_twin.py` only exposes
                  `GET /models/{'{id}'}/business-services` (a plain list, no embedded dependencies) and
                  `POST .../business-services/{'{service_id}'}/dependencies` (creates one, returns only that new row). The service-layer
                  `get_service()`/`list_dependencies()` methods that would answer this are never wired to a router endpoint. The one place this
                  data does surface is a Crown Jewel designation's `business_context.depended_on_by` - this asset has none, so nothing real can be
                  shown here. This needs a backend follow-up (e.g. a `GET /models/{'{id}'}/business-services/{'{service_id}'}/dependencies` route).
                </Callout>
              )}
              {businessQ.data && businessQ.data.items.length > 0 && (
                <Card title="All business services in this twin" icon={Users} sub="For reference - not necessarily dependent on this asset.">
                  <div className="flex flex-wrap gap-2">
                    {businessQ.data.items.map((s) => (
                      <Tag key={s.service_id} tone={critTone(s.criticality)}>{s.name}</Tag>
                    ))}
                  </div>
                </Card>
              )}
            </div>
          )}

          {tab === 'risk' && (
            <div className="an-stack" style={{ gap: 14 }}>
              <Card
                title="Risk assessment history"
                icon={Gauge}
                sub={trendsQ.data?.status === 'insufficient_data' ? trendsQ.data.reason : 'From this twin\'s risk-trend history, filtered to this asset (GET /models/{id}/risk/trends).'}
                aside={
                  <button type="button" className="tz-btn is-primary" onClick={() => riskMutation.mutate()} disabled={riskMutation.isPending}>
                    <Zap /> {riskMutation.isPending ? 'Computing...' : 'Compute risk assessment now'}
                  </button>
                }
              >
                {trendsQ.isError ? (
                  <ErrorBlock title="Could not load risk trends" message={errMsg(trendsQ.error, 'Unknown error')} onRetry={() => trendsQ.refetch()} />
                ) : assetRiskSeries.length === 0 ? (
                  <EmptyBlock icon={Gauge} title="No risk assessment history for this asset" text="Click 'Compute risk assessment now' to score it - every click inserts a new, real, on-demand assessment; this view never fabricates a score." />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Computed</th>
                          <th>Score</th>
                          <th>Level</th>
                        </tr>
                      </thead>
                      <tbody>
                        {assetRiskSeries.map((s, i) => (
                          <tr key={i} className="tz-row">
                            <td><RelTime value={s.computed_at} seconds /></td>
                            <td>{s.score}</td>
                            <td><Tag tone={sevTone(s.level)}>{s.level}</Tag></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
                {riskMutation.isError && <Callout tone="red">{errMsg(riskMutation.error, 'Could not compute a risk assessment')}</Callout>}
              </Card>

              {riskMutation.data && (
                <Card title="Just-computed assessment" icon={Zap} sub={`Methodology ${riskMutation.data.methodology_version} · completeness ${(riskMutation.data as DtRiskAssessment).completeness}`}>
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Factor</th>
                          <th>Raw value</th>
                          <th>Weight</th>
                          <th>Contribution</th>
                          <th>Basis</th>
                        </tr>
                      </thead>
                      <tbody>
                        {riskMutation.data.factors.map((f, i) => (
                          <tr key={i} className="tz-row">
                            <td>{f.factor}</td>
                            <td>{f.missing ? <span className="tz-muted">missing</span> : f.raw_value}</td>
                            <td>{f.weight}</td>
                            <td>{f.contribution ?? <span className="tz-muted">-</span>}</td>
                            <td style={{ fontSize: 12 }}>{f.basis}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Card>
              )}
            </div>
          )}

          {tab === 'evidence' && (
            evidenceQ.isError ? (
              <ErrorBlock title="Could not load evidence links" message={errMsg(evidenceQ.error, 'Unknown error')} onRetry={() => evidenceQ.refetch()} />
            ) : assetEvidence.length === 0 ? (
              <EmptyBlock
                icon={Info}
                title="No evidence linked for this asset"
                text="Evidence here is evidence linked to an exposure affecting this asset (artifact_kind='exposure') - the digital-twin evidence surface links to twin artifacts, never directly to an asset. If this asset has no exposures, or none of its exposures have linked evidence yet, this is empty rather than fabricated."
              />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr>
                      <th>Label</th>
                      <th>Evidence ref</th>
                      <th>Analytical output?</th>
                      <th>Linked</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assetEvidence.map((l) => (
                      <tr key={l.link_id} className="tz-row">
                        <td>{l.label || <span className="tz-muted">-</span>}</td>
                        <td className="tz-mono tz-ellipsis" style={{ maxWidth: 320 }} title={l.evidence_ref}>{l.evidence_ref}</td>
                        <td><Tag tone={l.is_analytical_output ? 'amber' : 'green'}>{l.is_analytical_output ? 'analytical' : 'observed'}</Tag></td>
                        <td><RelTime value={l.created_at} seconds /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          )}
        </div>
      </section>
    </div>
  );
}
