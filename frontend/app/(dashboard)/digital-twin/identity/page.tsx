'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Boxes, Fingerprint, Gem, Info, Network, RefreshCw, ShieldAlert, Users } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  digitalTwinEvidenceApi,
  digitalTwinExposureAnalysisApi,
  type DtAsset,
  type DtCriticalAsset,
  type DtExposure,
  type DtRelationship,
  type DtTwin,
} from '@/lib/api/digital-twin';
import {
  Callout,
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SearchBox,
  StripCell,
  Tag,
  TableSkeleton,
  errMsg,
} from '@/components/features/analysis-kit';

/** Same sessionStorage keys the Digital Twin Command Center / Topology Explorer use. */
const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

/** siorf/reasoning/graph.py `UnifiedGraph.reindex()`'s own authoritative definition of "identity
 *  kind" (`a["asset_type"] in ("identity","service_account","group","role")`) - the exact asset
 *  types the identity engine itself treats as a principal. Reused verbatim rather than guessing a
 *  different set; `policy`/`tenant` are deliberately excluded because the backend's own identity
 *  indexing excludes them too. */
const IDENTITY_ASSET_TYPES = ['identity', 'service_account', 'group', 'role'] as const;

/** Relationship types whose domain/range in siorf/intelligence/schema.py's `_REG` registry names
 *  'identity' on at least one side - every identity-touching edge type registered in this platform,
 *  not a guess. `MEMBER_OF` / `HAS_ROLE` / `ASSIGNED_ROLE` are singled out below as the spec's
 *  literal "group memberships / role assignments"; the rest are shown as "other identity
 *  relationships" so nothing registered is silently dropped. */
const GROUP_ROLE_REL_TYPES = new Set(['MEMBER_OF', 'HAS_ROLE', 'ASSIGNED_ROLE']);
const OTHER_IDENTITY_REL_TYPES = new Set([
  'BELONGS_TO', 'RUNS_AS', 'OWNS', 'AUTHENTICATES_TO', 'HAS_ACCESS_TO', 'MANAGED_BY',
  'CAN_ASSUME_ROLE', 'CAN_IMPERSONATE', 'TRUSTS', 'GRANTS_PERMISSION', 'INHERITS_PERMISSION',
  'MANAGES', 'CAN_MODIFY', 'DELEGATES_TO', 'BOUND_TO',
]);
const ALL_IDENTITY_REL_TYPES = new Set([...GROUP_ROLE_REL_TYPES, ...OTHER_IDENTITY_REL_TYPES]);

/** siorf/digital_twin/exposure.py's rule-id-to-category wiring: these are the two categories backed
 *  by a real, already-existing rule engine (`siorf.identity.analysis.privilege_findings`) - the
 *  platform's genuine "excessive permission" / "unnecessary trust" signal. */
const PRIVILEGE_CATEGORIES = new Set(['excessive_privilege', 'unnecessary_trust']);

const typeLabel = (t: string) => t.replace(/_/g, ' ');

function tone(c?: string | null): 'red' | 'amber' | 'green' | undefined {
  const v = String(c || '').toLowerCase();
  if (v === 'critical' || v === 'high') return 'red';
  if (v === 'medium') return 'amber';
  if (v === 'low') return 'green';
  return undefined;
}

export default function DigitalTwinIdentityExposurePage() {
  const queryClient = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'identity', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => {
    if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id);
  }, [ws, wsList]);

  const pickWs = (v: string) => {
    setWs(v);
    setTwinId('');
    setSelectedId(null);
    try {
      window.sessionStorage.setItem(WS_KEY, v);
      window.sessionStorage.removeItem(TWIN_KEY);
    } catch {
      /* ignore */
    }
  };
  const pickTwin = (id: string) => {
    setTwinId(id);
    setSelectedId(null);
    try {
      window.sessionStorage.setItem(TWIN_KEY, id);
    } catch {
      /* ignore */
    }
  };

  const models = useQuery({
    queryKey: ['dt', ws, 'identity', 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 100 }),
    enabled: Boolean(ws),
  });
  const twins: DtTwin[] = models.data?.items ?? [];
  useEffect(() => {
    if (ws && !twinId && twins.length) pickTwin(twins[0].twin_id);
  }, [ws, twinId, twins]);
  const twin = twins.find((t) => t.twin_id === twinId) || null;

  const enabled = Boolean(ws && twinId);

  const assetsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'identity', 'assets'],
    queryFn: () => digitalTwinApi.listAssets(ws, twinId, { limit: 2000 }),
    enabled,
  });
  const relsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'identity', 'relationships'],
    queryFn: () => digitalTwinApi.listRelationships(ws, twinId, { limit: 2000 }),
    enabled,
  });
  const exposuresQ = useQuery({
    queryKey: ['dt', ws, twinId, 'identity', 'exposures'],
    queryFn: () => digitalTwinApi.listExposures(ws, twinId, { limit: 1000 }),
    enabled,
  });
  const criticalQ = useQuery({
    queryKey: ['dt', ws, twinId, 'identity', 'critical-assets'],
    queryFn: () => digitalTwinApi.listCriticalAssets(ws, twinId),
    enabled,
  });

  const analyzeMutation = useMutation({
    mutationFn: () => digitalTwinExposureAnalysisApi.analyzeExposures(ws, twinId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['dt', ws, twinId, 'identity', 'exposures'] });
    },
  });

  const allAssets: DtAsset[] = assetsQ.data?.items ?? [];
  const identityAssets = useMemo(() => allAssets.filter((a) => (IDENTITY_ASSET_TYPES as readonly string[]).includes(a.asset_type)), [allAssets]);
  const identityIds = useMemo(() => new Set(identityAssets.map((a) => a.asset_id)), [identityAssets]);
  const assetById = useMemo(() => new Map(allAssets.map((a) => [a.asset_id, a])), [allAssets]);

  const allRels: DtRelationship[] = relsQ.data?.items ?? [];
  const identityRels = useMemo(
    () => allRels.filter((r) => ALL_IDENTITY_REL_TYPES.has(r.rel_type) && (identityIds.has(r.source_id) || identityIds.has(r.target_id))),
    [allRels, identityIds]
  );
  const groupRoleRels = identityRels.filter((r) => GROUP_ROLE_REL_TYPES.has(r.rel_type));
  const otherIdentityRels = identityRels.filter((r) => !GROUP_ROLE_REL_TYPES.has(r.rel_type));

  const allExposures: DtExposure[] = exposuresQ.data?.items ?? [];
  const privilegeExposures = useMemo(() => allExposures.filter((e) => PRIVILEGE_CATEGORIES.has(e.category)), [allExposures]);
  const privilegeExposureIds = useMemo(() => new Set(privilegeExposures.map((e) => e.exposure_id)), [privilegeExposures]);

  const criticalAssets: DtCriticalAsset[] = criticalQ.data ?? [];
  const relevantCritical = useMemo(
    () => criticalAssets.filter((c) => identityIds.has(c.target_id) || c.designation_source === 'identity_privilege' || c.designation_source === 'dependency_importance'),
    [criticalAssets, identityIds]
  );

  const evidenceQ = useQuery({
    queryKey: ['dt', ws, twinId, 'identity', 'evidence'],
    queryFn: () => digitalTwinEvidenceApi.listEvidenceLinks(ws, twinId, 'exposure'),
    enabled,
  });
  const relevantEvidence = useMemo(() => (evidenceQ.data ?? []).filter((l) => privilegeExposureIds.has(l.artifact_id)), [evidenceQ.data, privilegeExposureIds]);

  const q = query.trim().toLowerCase();
  const visibleIdentities = useMemo(
    () => identityAssets.filter((a) => !q || a.display_name.toLowerCase().includes(q) || String(a.canonical_key || '').toLowerCase().includes(q)),
    [identityAssets, q]
  );

  const exposureCountFor = (assetId: string) => privilegeExposures.filter((e) => e.affected_entity_id === assetId).length;

  const scope = selectedId ? (ids: string[]) => ids.includes(selectedId) : null;

  const shownGroupRoleRels = scope ? groupRoleRels.filter((r) => scope([r.source_id, r.target_id])) : groupRoleRels;
  const shownOtherRels = scope ? otherIdentityRels.filter((r) => scope([r.source_id, r.target_id])) : otherIdentityRels;
  const shownPrivExposures = selectedId ? privilegeExposures.filter((e) => e.affected_entity_id === selectedId) : privilegeExposures;
  const shownCritical = selectedId ? relevantCritical.filter((c) => c.target_id === selectedId) : relevantCritical;

  const loading = enabled && (assetsQ.isLoading || relsQ.isLoading || exposuresQ.isLoading || criticalQ.isLoading);
  const isError = assetsQ.isError || relsQ.isError || exposuresQ.isError || criticalQ.isError;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Identity Exposure Explorer']}
        title="Identity Exposure Explorer"
        icon={Fingerprint}
        subtitle="Identity-kind assets in this twin's scope (identity / service_account / group / role), their group/role relationships, and real privilege-exposure candidates from siorf.identity.analysis.privilege_findings (excessive_privilege / unnecessary_trust categories) - nothing here is a heuristic invented for this screen."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">
            Workspace
            <select
              aria-label="Workspace"
              value={ws}
              onChange={(e) => pickWs(e.target.value)}
              className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
            >
              {(wsList?.workspaces ?? []).map((w) => (
                <option key={w.workspace_id} value={w.workspace_id}>
                  {w.name}
                </option>
              ))}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Identity exposure"
        steps={[
          { label: 'Pick twin', hint: 'A named, typed scope over the asset/identity graph' },
          { label: 'Review identities', hint: 'Group memberships, role assignments, trust edges' },
          { label: 'Privilege exposures', hint: 'Real rule-engine findings, re-run on demand' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Fingerprint} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && models.isLoading && <PanelSkeleton rows={3} />}
      {ws && models.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load digital twins" message={errMsg(models.error, 'Unknown error')} onRetry={() => models.refetch()} />
        </section>
      )}
      {ws && !models.isLoading && !models.isError && twins.length === 0 && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="No digital twins yet" text="Create one from the Digital Twin Command Center first.">
            <Link href="/digital-twin" className="tz-btn">
              Open Command Center
            </Link>
          </EmptyBlock>
        </section>
      )}

      {ws && twins.length > 0 && (
        <Card
          title="Digital twin"
          icon={Boxes}
          sub={`${twins.length} twin(s) in this workspace`}
          aside={
            <button type="button" className="tz-btn is-primary" onClick={() => analyzeMutation.mutate()} disabled={!twinId || analyzeMutation.isPending}>
              <RefreshCw /> {analyzeMutation.isPending ? 'Analyzing...' : 'Run exposure analysis'}
            </button>
          }
        >
          <div className="flex flex-wrap gap-2">
            {twins.map((t) => (
              <button key={t.twin_id} type="button" className="tz-chip" aria-pressed={twinId === t.twin_id} onClick={() => pickTwin(t.twin_id)} title={t.description || t.name}>
                {t.name} <Tag tone="blue">{t.twin_type}</Tag>
              </button>
            ))}
          </div>
          {analyzeMutation.isSuccess && (
            <Callout tone="green">
              Analysis complete: {Object.entries(analyzeMutation.data.created)
                .map(([k, v]) => `${v} ${typeLabel(k)}`)
                .join(', ')}{' '}
              over {analyzeMutation.data.scope_asset_count} in-scope asset(s).
              {!analyzeMutation.data.control_table_available && ' (missing_control was skipped: px_controls table unavailable in this deployment.)'}
            </Callout>
          )}
          {analyzeMutation.isError && <Callout tone="red">{errMsg(analyzeMutation.error, 'Could not run exposure analysis')}</Callout>}
        </Card>
      )}

      {ws && twin && (
        <>
          {loading && (
            <>
              <PanelSkeleton rows={2} />
              <PanelSkeleton rows={8} minHeight={300} />
            </>
          )}

          {isError && (
            <section className="tz-card">
              <ErrorBlock
                title="Could not load identity exposure data"
                message={errMsg(assetsQ.error || relsQ.error || exposuresQ.error || criticalQ.error, 'Unknown error')}
                onRetry={() => {
                  assetsQ.refetch();
                  relsQ.refetch();
                  exposuresQ.refetch();
                  criticalQ.refetch();
                }}
              />
            </section>
          )}

          {!loading && !isError && (
            <>
              <div className="tz-strip" aria-label="Identity exposure summary">
                <StripCell label="Identity-kind assets">{identityAssets.length}</StripCell>
                <StripCell label="Group/role relationships">{groupRoleRels.length}</StripCell>
                <StripCell label="Other identity relationships">{otherIdentityRels.length}</StripCell>
                <StripCell label="Privilege exposure candidates" sub="excessive_privilege + unnecessary_trust">
                  {privilegeExposures.length}
                </StripCell>
                <StripCell label="Relevant critical assets">{relevantCritical.length}</StripCell>
              </div>

              {identityAssets.length === 0 ? (
                <section className="tz-card">
                  <EmptyBlock icon={Fingerprint} title="No identity-kind assets in scope" text="This twin's in-scope asset graph has no asset_type in (identity, service_account, group, role) yet - nothing to show, not a loading error." />
                </section>
              ) : (
                <Card
                  title="Identities"
                  icon={Users}
                  sub={`${identityAssets.length} identity-kind asset(s)${selectedId ? ' · filtering the panels below to the selected identity' : ''}`}
                  aside={
                    <>
                      <SearchBox value={query} onChange={setQuery} placeholder="Find by name or key" ariaLabel="Find identity" />
                      {selectedId && (
                        <button type="button" className="tz-btn" onClick={() => setSelectedId(null)}>
                          Clear selection
                        </button>
                      )}
                    </>
                  }
                >
                  {visibleIdentities.length === 0 ? (
                    <EmptyBlock icon={Users} title="No identities match this search" />
                  ) : (
                    <div className="an-table-wrap">
                      <table className="tz-table is-min-640">
                        <thead>
                          <tr>
                            <th>Identity</th>
                            <th>Type</th>
                            <th>Criticality</th>
                            <th>Privilege exposures</th>
                            <th></th>
                          </tr>
                        </thead>
                        <tbody>
                          {visibleIdentities.map((a) => (
                            <tr key={a.asset_id} className="tz-row" aria-selected={selectedId === a.asset_id} onClick={() => setSelectedId(selectedId === a.asset_id ? null : a.asset_id)}>
                              <td style={{ maxWidth: 320 }}>
                                <span className="tz-cell-title tz-ellipsis" title={a.display_name}>{a.display_name}</span>
                              </td>
                              <td>{typeLabel(a.asset_type)}</td>
                              <td>{a.criticality ? <Tag tone={tone(a.criticality)}>{a.criticality}</Tag> : <span className="tz-muted">unrated</span>}</td>
                              <td>{exposureCountFor(a.asset_id) > 0 ? <Tag tone="red">{exposureCountFor(a.asset_id)}</Tag> : 0}</td>
                              <td>
                                <Link href={`/digital-twin/assets/${encodeURIComponent(a.asset_id)}`} className="tz-btn" onClick={(e) => e.stopPropagation()}>
                                  Inspect
                                </Link>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
              )}

              <Card title="Group memberships & role assignments" icon={Network} sub="MEMBER_OF / HAS_ROLE / ASSIGNED_ROLE relationships touching an identity-kind asset.">
                {shownGroupRoleRels.length === 0 ? (
                  <EmptyBlock icon={Network} title="None recorded" text="No MEMBER_OF, HAS_ROLE or ASSIGNED_ROLE relationship touches the identities shown above." />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Identity</th>
                          <th>Relationship</th>
                          <th>Target</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shownGroupRoleRels.map((r, i) => {
                          const src = assetById.get(r.source_id);
                          const dst = assetById.get(r.target_id);
                          return (
                            <tr key={i} className="tz-row">
                              <td>{src?.display_name || r.source_id}</td>
                              <td><Tag>{r.rel_type}</Tag></td>
                              <td>{dst?.display_name || r.target_id}</td>
                              <td>{r.status}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>

              <Card title="Other identity relationships" icon={Network} sub="Every other registered identity-touching relationship type (trust, permission grants, impersonation, delegation, etc.) - siorf/intelligence/schema.py's full registry, not a curated subset.">
                {shownOtherRels.length === 0 ? (
                  <EmptyBlock icon={Network} title="None recorded" />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Source</th>
                          <th>Relationship</th>
                          <th>Target</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shownOtherRels.slice(0, 200).map((r, i) => {
                          const src = assetById.get(r.source_id);
                          const dst = assetById.get(r.target_id);
                          return (
                            <tr key={i} className="tz-row">
                              <td>{src?.display_name || r.source_id}</td>
                              <td><Tag>{r.rel_type}</Tag></td>
                              <td>{dst?.display_name || r.target_id}</td>
                              <td>{r.status}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>

              <Card title="Privilege exposure candidates" icon={ShieldAlert} sub="dt_exposures rows with category excessive_privilege or unnecessary_trust - wired to siorf.identity.analysis.privilege_findings. Run exposure analysis above to refresh.">
                {shownPrivExposures.length === 0 ? (
                  <EmptyBlock icon={ShieldAlert} title="No privilege exposure candidates" text="Either none exist for these identities, or exposure analysis hasn't been run for this twin yet - click 'Run exposure analysis' above." />
                ) : (
                  <div className="an-stack" style={{ gap: 8 }}>
                    {shownPrivExposures.map((e) => {
                      const a = assetById.get(e.affected_entity_id);
                      return (
                        <div key={e.exposure_id} className="an-item" data-sev={tone(e.severity) || undefined}>
                          <div className="an-item-head">
                            <span className="an-item-title">
                              <Tag tone="red">{e.category.replace(/_/g, ' ')}</Tag>{' '}
                              {a ? (
                                <Link href={`/digital-twin/assets/${encodeURIComponent(a.asset_id)}`}>{a.display_name}</Link>
                              ) : (
                                <span className="tz-mono">{e.affected_entity_id}</span>
                              )}
                            </span>
                            <span style={{ display: 'inline-flex', gap: 6 }}>
                              <Tag tone={tone(e.severity)}>{e.severity}</Tag>
                              <Tag>{e.status}</Tag>
                            </span>
                          </div>
                          {e.business_context && typeof e.business_context === 'object' && 'explanation' in (e.business_context as any) && (
                            <p className="an-item-sub">{String((e.business_context as any).explanation)}</p>
                          )}
                          {e.recommended_mitigation && <p className="an-item-sub">{e.recommended_mitigation}</p>}
                          <p className="an-item-sub" style={{ fontSize: 11 }}>
                            Confidence: {e.confidence} · Evidence: {e.evidence_refs.join(', ')} · <RelTime value={e.created_at} seconds />
                          </p>
                        </div>
                      );
                    })}
                  </div>
                )}
              </Card>

              <Card title="Relevant critical assets" icon={Gem} sub="GET /models/{id}/critical-assets, cross-referenced to identity-kind targets or identity-privilege/dependency-linked designations.">
                {shownCritical.length === 0 ? (
                  <EmptyBlock icon={Gem} title="No relevant critical-asset designations" />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-640">
                      <thead>
                        <tr>
                          <th>Target</th>
                          <th>Kind</th>
                          <th>Source</th>
                          <th>Rationale</th>
                        </tr>
                      </thead>
                      <tbody>
                        {shownCritical.map((c) => {
                          const a = assetById.get(c.target_id);
                          return (
                            <tr key={c.designation_id} className="tz-row">
                              <td>{a ? <Link href={`/digital-twin/assets/${encodeURIComponent(a.asset_id)}`}>{a.display_name}</Link> : <span className="tz-mono">{c.target_id}</span>}</td>
                              <td>{c.target_kind}</td>
                              <td><Tag>{c.designation_source}</Tag></td>
                              <td style={{ maxWidth: 360 }}><span className="tz-ellipsis" title={c.rationale || ''}>{c.rationale || '-'}</span></td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>

              <Card title="Evidence" icon={Info} sub="Evidence linked to privilege-exposure artifacts (artifact_kind='exposure') for the identities shown above.">
                {evidenceQ.isLoading ? (
                  <TableSkeleton rows={3} cols={3} />
                ) : evidenceQ.isError ? (
                  <ErrorBlock title="Could not load evidence links" message={errMsg(evidenceQ.error, 'Unknown error')} onRetry={() => evidenceQ.refetch()} />
                ) : relevantEvidence.length === 0 ? (
                  <EmptyBlock icon={Info} title="No evidence linked" text="No evidence has been linked to a privilege-exposure artifact for these identities yet." />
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
                        {relevantEvidence.map((l) => (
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
                )}
              </Card>
            </>
          )}
        </>
      )}

      {ws && twinId && !twin && !models.isLoading && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="Selected twin not found" text="It may have been archived or removed. Pick another twin above." />
        </section>
      )}
    </div>
  );
}
