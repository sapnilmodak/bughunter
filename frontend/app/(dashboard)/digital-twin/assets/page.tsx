'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Boxes, Network } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import { digitalTwinApi, type DtAsset, type DtTwin } from '@/lib/api/digital-twin';
import {
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  SearchBox,
  Tag,
  TableSkeleton,
  errMsg,
} from '@/components/features/analysis-kit';

/** Same sessionStorage keys the Digital Twin Command Center (`/digital-twin`) and Topology
 *  Explorer (`/digital-twin/topology`) already use. */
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

export default function DigitalTwinAssetListPage() {
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [query, setQuery] = useState('');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem(WS_KEY) || '');
      setTwinId(window.sessionStorage.getItem(TWIN_KEY) || '');
    } catch {
      /* storage unavailable */
    }
  }, []);

  const { data: wsList } = useQuery({ queryKey: ['dt', 'asset-list', 'workspaces'], queryFn: () => workspacesApi.list() });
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
    queryKey: ['dt', ws, 'asset-list', 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 100 }),
    enabled: Boolean(ws),
  });
  const twins: DtTwin[] = models.data?.items ?? [];
  useEffect(() => {
    if (ws && !twinId && twins.length) pickTwin(twins[0].twin_id);
  }, [ws, twinId, twins]);
  const twin = twins.find((t) => t.twin_id === twinId) || null;

  const assetsQ = useQuery({
    queryKey: ['dt', ws, twinId, 'asset-list', 'assets'],
    queryFn: () => digitalTwinApi.listAssets(ws, twinId, { limit: 2000 }),
    enabled: Boolean(ws && twinId),
  });
  const assets: DtAsset[] = assetsQ.data?.items ?? [];

  const q = query.trim().toLowerCase();
  const visible = useMemo(
    () =>
      assets.filter(
        (a) =>
          !q ||
          a.display_name.toLowerCase().includes(q) ||
          String(a.canonical_key || '').toLowerCase().includes(q) ||
          a.asset_type.toLowerCase().includes(q)
      ),
    [assets, q]
  );

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Security Digital Twin', 'Assets']}
        title="Digital Twin Assets"
        icon={Boxes}
        subtitle="Every asset in this twin's current scope (GET /models/{id}/assets). Open one for its full inspector: relationships, exposures, control coverage, business dependencies, risk history and evidence."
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
        title="Asset inventory"
        steps={[
          { label: 'Pick twin', hint: 'A named, typed scope over the asset graph' },
          { label: 'Find asset', hint: 'Search by name, canonical key or type' },
          { label: 'Inspect', hint: 'Open the full Asset Inspector' },
        ]}
      />

      {!ws && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="No workspace selected" text="Pick a workspace above, or create one under Workspaces first." />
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
        <Card title="Digital twin" icon={Boxes} sub={`${twins.length} twin(s) in this workspace`}>
          <div className="flex flex-wrap gap-2">
            {twins.map((t) => (
              <button key={t.twin_id} type="button" className="tz-chip" aria-pressed={twinId === t.twin_id} onClick={() => pickTwin(t.twin_id)} title={t.description || t.name}>
                {t.name} <Tag tone="blue">{t.twin_type}</Tag>
              </button>
            ))}
          </div>
        </Card>
      )}

      {ws && twin && (
        <Card
          title="Assets"
          icon={Network}
          sub={`${assetsQ.data?.total ?? assets.length} asset(s) in "${twin.name}"`}
          aside={<SearchBox value={query} onChange={setQuery} placeholder="Find by name, key or type" ariaLabel="Find asset" />}
        >
          {assetsQ.isLoading ? (
            <TableSkeleton rows={8} cols={4} />
          ) : assetsQ.isError ? (
            <ErrorBlock title="Could not load assets" message={errMsg(assetsQ.error, 'Unknown error')} onRetry={() => assetsQ.refetch()} />
          ) : visible.length === 0 ? (
            <EmptyBlock icon={Network} title={assets.length === 0 ? 'No assets in scope' : 'No assets match this search'} text={assets.length === 0 ? "This twin's asset_scope matches nothing in the current asset graph yet." : undefined} />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Type</th>
                    <th>Criticality</th>
                    <th>Lifecycle</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((a) => (
                    <tr key={a.asset_id} className="tz-row">
                      <td style={{ maxWidth: 420 }}>
                        <Link href={`/digital-twin/assets/${encodeURIComponent(a.asset_id)}`} className="tz-cell-title tz-ellipsis" title={a.display_name}>
                          {a.display_name}
                        </Link>
                      </td>
                      <td>{typeLabel(a.asset_type)}</td>
                      <td>{a.criticality ? <Tag tone={critTone(a.criticality)}>{a.criticality}</Tag> : <span className="tz-muted">unrated</span>}</td>
                      <td>{a.lifecycle_status || <span className="tz-muted">-</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {ws && twinId && !twin && !models.isLoading && (
        <section className="tz-card">
          <EmptyBlock icon={Boxes} title="Selected twin not found" text="It may have been archived or removed. Pick another twin from the Command Center." />
        </section>
      )}
    </div>
  );
}
