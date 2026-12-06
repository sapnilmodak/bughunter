'use client';

import { useEffect, useMemo, useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import {
  Boxes,
  Network,
  ShieldAlert,
  Gauge,
  Flame,
  FlaskConical,
  Wrench,
  Gem,
  Plus,
} from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import { digitalTwinApi, type DtTwin } from '@/lib/api/digital-twin';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** Same `sessionStorage` pattern blast-radius/reasoning use for `workspace_id`, but with its own key
 *  (the twin picked here is a Digital-Twin-specific choice, not the general workspace picker). */
const WS_KEY = 'ic.ws';
const TWIN_KEY = 'dt.twin_id';

function MetricLink({
  href,
  label,
  value,
  hint,
  icon: Icon,
}: {
  href: string;
  label: string;
  value: React.ReactNode;
  hint?: string;
  icon: React.ComponentType<{ className?: string }>;
}) {
  return (
    <Link href={href} className="tz-row" style={{ display: 'flex', flexDirection: 'column', gap: 4, padding: 14, borderRadius: 10, textDecoration: 'none' }}>
      <span style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--text-secondary)' }}>
        <Icon className="h-3.5 w-3.5" aria-hidden /> {label}
      </span>
      <span style={{ fontSize: 24, fontWeight: 600, color: 'var(--text-primary)' }}>{value}</span>
      {hint && <span style={{ fontSize: 11, color: 'var(--text-secondary)' }}>{hint}</span>}
    </Link>
  );
}

export default function DigitalTwinCommandCenterPage() {
  const router = useRouter();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState('enterprise');
  const [createError, setCreateError] = useState<string | null>(null);

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => {
    if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id);
  }, [ws, wsList]);

  const pickWs = (v: string) => {
    setWs(v);
    setTwinId('');
    try {
      window.sessionStorage.setItem(WS_KEY, v);
      window.sessionStorage.removeItem(TWIN_KEY);
    } catch {
      /* ignore */
    }
  };

  const pickTwin = (id: string) => {
    setTwinId(id);
    try {
      window.sessionStorage.setItem(TWIN_KEY, id);
    } catch {
      /* ignore */
    }
  };

  const models = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 100 }),
    enabled: Boolean(ws),
  });

  const twins: DtTwin[] = models.data?.items ?? [];
  useEffect(() => {
    if (!twinId && twins.length) pickTwin(twins[0].twin_id);
  }, [twinId, twins]);

  // GET /models/{id} directly (not just picked out of the list page above) - the single-model detail
  // route this platform's own route-coverage check flagged as having a client but no caller.
  const twinDetail = useQuery({
    queryKey: ['dt', ws, twinId, 'model'],
    queryFn: () => digitalTwinApi.getModel(ws, twinId),
    enabled: Boolean(ws && twinId),
  });
  const twin = twinDetail.data ?? twins.find((t) => t.twin_id === twinId) ?? null;

  const assets = useQuery({
    queryKey: ['dt', ws, twinId, 'assets'],
    queryFn: () => digitalTwinApi.listAssets(ws, twinId, { limit: 1 }),
    enabled: Boolean(ws && twinId),
  });
  const relationships = useQuery({
    queryKey: ['dt', ws, twinId, 'relationships'],
    queryFn: () => digitalTwinApi.listRelationships(ws, twinId, { limit: 1 }),
    enabled: Boolean(ws && twinId),
  });
  const criticalAssets = useQuery({
    queryKey: ['dt', ws, twinId, 'critical-assets'],
    queryFn: () => digitalTwinApi.listCriticalAssets(ws, twinId),
    enabled: Boolean(ws && twinId),
  });
  const quality = useQuery({
    queryKey: ['dt', ws, twinId, 'quality'],
    queryFn: () => digitalTwinApi.getQuality(ws, twinId),
    enabled: Boolean(ws && twinId),
  });
  const exposures = useQuery({
    queryKey: ['dt', ws, twinId, 'exposures'],
    queryFn: () => digitalTwinApi.listExposures(ws, twinId, { limit: 500 }),
    enabled: Boolean(ws && twinId),
  });

  const openExposures = useMemo(() => (exposures.data?.items ?? []).filter((e) => e.status === 'open'), [exposures.data]);
  const controlGaps = useMemo(() => (exposures.data?.items ?? []).filter((e) => e.category === 'missing_control'), [exposures.data]);

  const anyLoading = Boolean(ws && twinId) && (assets.isLoading || relationships.isLoading || criticalAssets.isLoading || quality.isLoading || exposures.isLoading);

  const handleCreate = async () => {
    setCreateError(null);
    if (!newName.trim()) {
      setCreateError('name is required');
      return;
    }
    try {
      const created = await digitalTwinApi.createModel(ws, { name: newName.trim(), twin_type: newType });
      setCreating(false);
      setNewName('');
      await models.refetch();
      pickTwin(created.twin_id);
    } catch (e) {
      setCreateError(errMsg(e, 'Could not create digital twin'));
    }
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin']}
        title="Digital Twin Command Center"
        icon={Boxes}
        subtitle="A digital twin is a named, typed scope over the existing asset/identity graph — it copies nothing on creation. Pick or create one below to see its real, currently-computed metrics; nothing shown here is fabricated for a twin that has no data yet."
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
        title="Digital twin flow"
        steps={[
          { label: 'Pick/create twin', hint: 'A named, typed scope over the existing asset graph' },
          { label: 'Sync & assess', hint: 'Load the current graph into scope, measure quality honestly' },
          { label: 'Drill down', hint: 'Topology, risk, exposures, simulations, remediation, reports' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
        </section>
      )}

      {ws && models.isLoading && <PanelSkeleton rows={4} />}

      {ws && models.isError && (
        <section className="tz-card">
          <ErrorBlock title="Could not load digital twins" message={errMsg(models.error, 'Unknown error')} onRetry={() => models.refetch()} />
        </section>
      )}

      {ws && !models.isLoading && !models.isError && (
        <Card
          title="Digital twin"
          icon={Network}
          sub={`${twins.length} twin(s) in this workspace`}
          aside={
            <button type="button" className="tz-btn" onClick={() => setCreating((v) => !v)}>
              <Plus /> New twin
            </button>
          }
        >
          {twins.length === 0 && !creating ? (
            <EmptyBlock icon={Boxes} title="No digital twins yet" text="Create one to define a named, typed scope over this workspace's existing asset graph.">
              <button type="button" className="tz-btn" onClick={() => setCreating(true)}>
                <Plus /> New twin
              </button>
            </EmptyBlock>
          ) : (
            <div className="flex flex-wrap gap-2" style={{ marginBottom: creating ? 14 : 0 }}>
              {twins.map((t) => (
                <button
                  key={t.twin_id}
                  type="button"
                  className="tz-chip"
                  aria-pressed={twinId === t.twin_id}
                  onClick={() => pickTwin(t.twin_id)}
                  title={t.description || t.name}
                >
                  {t.name} <Tag tone="blue">{t.twin_type}</Tag>
                </button>
              ))}
            </div>
          )}

          {creating && (
            <div className="an-stack" style={{ gap: 10, marginTop: 10, maxWidth: 480 }}>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">
                Name
                <input
                  className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="e.g. Production enterprise twin"
                />
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">
                Twin type
                <select
                  className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary"
                  value={newType}
                  onChange={(e) => setNewType(e.target.value)}
                >
                  {['enterprise', 'business_unit', 'data_center', 'cloud_environment', 'application_environment', 'identity_environment', 'kubernetes_environment', 'assessment_scope'].map(
                    (t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    )
                  )}
                </select>
              </label>
              {createError && <p className="tz-muted" style={{ color: 'var(--red)' }}>{createError}</p>}
              <div className="flex gap-2">
                <button type="button" className="tz-btn is-primary" onClick={handleCreate}>
                  Create
                </button>
                <button type="button" className="tz-btn" onClick={() => setCreating(false)}>
                  Cancel
                </button>
              </div>
            </div>
          )}
        </Card>
      )}

      {ws && twin && (
        <>
          <div className="tz-strip" aria-label="Twin summary">
            <div className="tz-strip-cell">
              <div className="tz-strip-label">Twin</div>
              <div className="tz-strip-value">{twin.name}</div>
              <div className="tz-strip-sub">{twin.twin_type} &middot; v{twin.model_version}{twin.archived ? ' · archived' : ''}</div>
            </div>
            <div className="tz-strip-cell">
              <div className="tz-strip-label">Data sources</div>
              <div className="tz-strip-value">{twin.data_sources.length || 'default'}</div>
            </div>
          </div>

          {anyLoading && <PanelSkeleton rows={6} />}

          <div className="grid gap-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/topology"
                label="Modeled assets / relationships"
                icon={Network}
                value={
                  assets.isError || relationships.isError
                    ? 'Unavailable'
                    : `${assets.data?.total ?? '—'} / ${relationships.data?.total ?? '—'}`
                }
                hint="In-scope assets and relationships from the live graph"
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/crown-jewels"
                label="Critical assets"
                icon={Gem}
                value={criticalAssets.isError ? 'Unavailable' : criticalAssets.data?.length ?? '—'}
                hint="Analyst-designated or auto-suggested crown jewels"
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/quality"
                label="Evidence coverage"
                icon={Gauge}
                value={
                  quality.isError
                    ? 'Unavailable'
                    : quality.data?.evidence_completeness != null
                      ? `${quality.data.evidence_completeness}%`
                      : 'UNKNOWN'
                }
                hint={quality.data ? `Control coverage: ${quality.data.control_coverage_pct != null ? quality.data.control_coverage_pct + '%' : 'UNKNOWN'}` : undefined}
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/risk"
                label="Confirmed exposures"
                icon={ShieldAlert}
                value={exposures.isError ? 'Unavailable' : openExposures.length}
                hint={`${exposures.data?.total ?? 0} total recorded`}
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/remediation"
                label="Open control gaps"
                icon={Wrench}
                value={exposures.isError ? 'Unavailable' : controlGaps.length}
                hint="Exposures categorized missing_control"
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/simulations"
                label="Simulations"
                icon={FlaskConical}
                value="View"
                hint="This surface has no list-all-simulations route — open a job by id, or start one"
              />
            </div>
            <div className="tz-card">
              <MetricLink
                href="/digital-twin/blast-radius"
                label="Blast radius"
                icon={Flame}
                value="View"
                hint="Twin-scoped blast-radius assessments"
              />
            </div>
          </div>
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
