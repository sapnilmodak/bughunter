'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { workspacesApi } from '@/lib/api/workspaces';
import { IcAsset, IcBatch, IcEvent, IcEvidence, IcFinding, INTELLIGENCE_PERMISSIONS, intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Col, Drawer, Empty, ErrorBox, EvidenceList, KV, PagedList, SEV, StatusBadge, toneFor, usePermissions } from '@/components/features/platform-audit/shared';
import { apiClient } from '@/lib/api/client';
import { downloadBlob } from '@/lib/platform-audit/export';
import { AiPanel, CorrelationCenter, GraphCanvas, IdentityExplorer, IntelligenceSettings, MergeReview, OperationsHealth, QualityIssues, RiskIntelligence } from './IntelligenceExtras';
import { GetStarted, SourceReadiness } from './GetStarted';
import { AiAuditLog, EntityCorrelations, RelationshipBrowser, RiskPolicies } from './IntelligenceGovernance';
import { Activity, AlertTriangle, FileCheck2, Layers, Network, ShieldCheck, Trash2, Zap } from 'lucide-react';
import { ArcSelector, AssetGlobe, ConsoleHeader, FlowDiagram, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { ASSET_SECTIONS, AssetSection, AssetSectionView, Checkpoints, EventDrawer, FindingEvidence, JobDrawer } from './IntelligenceDetail';
import { CopyButton } from '@/components/features/scans/TriageKit';

type Tab = 'overview' | 'assets' | 'findings' | 'risk' | 'correlation' | 'graph' | 'identities' | 'merges' | 'evidence' | 'quality' | 'ingestion' | 'events' | 'operations' | 'settings';
// `advanced` tabs expose operator/engineering detail; Guided mode (the default) shows the analyst workflow only.
const TABS: { id: Tab; label: string; advanced?: boolean }[] = [
  { id: 'overview', label: 'Overview' }, { id: 'assets', label: 'Asset Explorer' }, { id: 'findings', label: 'Findings Intelligence' },
  { id: 'risk', label: 'Risk Intelligence' }, { id: 'correlation', label: 'Correlation Center' }, { id: 'graph', label: 'Relationship Graph' },
  { id: 'identities', label: 'Identity Explorer' }, { id: 'merges', label: 'Merge Review' }, { id: 'evidence', label: 'Evidence Explorer' },
  { id: 'quality', label: 'Data Quality' }, { id: 'ingestion', label: 'Data Sources' }, { id: 'events', label: 'Event Monitor', advanced: true },
  { id: 'operations', label: 'Operations', advanced: true }, { id: 'settings', label: 'Settings', advanced: true },
];
const IDS = new Set<string>(TABS.map((t) => t.id));
const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const STATUSES = ['new', 'triaged', 'confirmed', 'false_positive', 'accepted_risk', 'remediation_planned', 'remediated', 'retest_pending', 'closed', 'reopened'];

export function IntelligenceApp() {
  const [tab, setTabState] = useState<Tab>('overview');
  const [ws, setWs] = useState('');
  const [crumb, setCrumb] = useState<string | null>(null);
  const [graphRoot, setGraphRoot] = useState<{ id: string; kind: 'asset' | 'finding' } | null>(null);
  const [advanced, setAdvanced] = useState(false);
  useEffect(() => {
    const read = () => { const h = window.location.hash.replace('#', ''); setTabState((IDS.has(h) ? h : 'overview') as Tab); if (TABS.find((t) => t.id === h)?.advanced) setAdvanced(true); };
    read();
    window.addEventListener('hashchange', read);
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); setAdvanced(window.sessionStorage.getItem('ic.adv') === '1' || !!TABS.find((t) => t.id === window.location.hash.replace('#', ''))?.advanced); } catch { /* storage unavailable: selection just is not remembered */ }
    return () => window.removeEventListener('hashchange', read);
  }, []);
  const setTab = useCallback((t: Tab) => { window.location.hash = t; setTabState(t); setCrumb(null); }, []);
  const pickWs = (v: string) => { setWs(v); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };
  const { data: wsList, isLoading, error, refetch } = useQuery({ queryKey: ['ic', 'workspaces'], queryFn: () => workspacesApi.list() });
  // A remembered workspace that no longer exists (deleted, or another user's session) must not leave the page empty and silent.
  useEffect(() => {
    const list = wsList?.workspaces ?? [];
    if (list.length && (!ws || !list.some((w) => w.workspace_id === ws))) pickWs(list[0].workspace_id);
  }, [ws, wsList]);
  const rootGraph = (id: string | null, kind: 'asset' | 'finding' = 'asset') => setGraphRoot(id ? { id, kind } : null);
  const openGraph = (id: string) => { rootGraph(id); setTab('graph'); };
  const wsName = wsList?.workspaces?.find((w) => w.workspace_id === ws)?.name;
  const [confirmDeleteWs, setConfirmDeleteWs] = useState(false);
  const addToast = useUIStore((s) => s.addToast);
  const deleteWs = useMutation({
    mutationFn: () => workspacesApi.remove(ws),
    onSuccess: (res) => {
      addToast(res.message || 'Workspace deleted', 'success');
      setConfirmDeleteWs(false);
      try { window.sessionStorage.removeItem('ic.ws'); } catch { /* ignore */ }
      setWs('');
      qc.invalidateQueries({ queryKey: ['ic', 'workspaces'] });
    },
    onError: (e: Error) => addToast(e.message || 'Could not delete workspace', 'error'),
  });
  // App-wide: whichever tab the user is on when an ingestion finishes, every cached list/number of this workspace is stale and is refetched once.
  const qc = useQueryClient();
  const readiness = useQuery({
    queryKey: ['ic', ws, 'readiness'], queryFn: () => intelligenceApi.readiness(ws), enabled: !!ws,
    refetchInterval: (q: any) => (q?.state?.data?.items?.some((i: { running: boolean }) => i.running) ? 1500 : 20000),
  });
  const ingesting = !!readiness.data?.items.some((i) => i.running);
  const wasIngesting = useRef(false);
  useEffect(() => {
    if (wasIngesting.current && !ingesting) qc.invalidateQueries({ queryKey: ['ic', ws] });
    wasIngesting.current = ingesting;
  }, [ingesting, qc, ws]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Intelligence Core', TABS.find((t) => t.id === tab)?.label ?? '', ...(crumb ? [crumb] : [])]}
        title="Intelligence Command Center"
        icon={Network}
        subtitle="Canonical assets, findings, evidence and relationships assembled from the platform's own engines. Every record keeps its source; every number links to the rows behind it."
        pills={<>
          <Pill tone="live" dot>{ingesting ? 'Ingesting' : 'Live'}</Pill>
          {wsName && <Pill tone="accent">Workspace {wsName}</Pill>}
        </>}
        actions={<>
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => pickWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
          {ws && (
            <button
              type="button"
              aria-label={`Delete workspace ${wsName ?? ''}`}
              title="Delete this workspace"
              onClick={() => setConfirmDeleteWs(true)}
              className="flex items-center gap-1.5 rounded-lg border border-theme px-2.5 py-1.5 text-xs text-text-secondary hover:border-red-400/50 hover:text-red-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </button>
          )}
          <label className="flex items-center gap-2 text-xs text-text-secondary" title="Advanced mode adds Events, Operations and Settings">
            <input type="checkbox" checked={advanced} onChange={(e) => { setAdvanced(e.target.checked); try { window.sessionStorage.setItem('ic.adv', e.target.checked ? '1' : '0'); } catch { /* ignore */ } if (!e.target.checked && TABS.find((t) => t.id === tab)?.advanced) setTab('overview'); }} />
            Advanced mode
          </label>
        </>}
      />
      <TabRail ariaLabel="Intelligence sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS.filter((t) => advanced || !t.advanced).map((t) => ({ id: t.id, label: t.label }))} />      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <CreateWorkspace onCreated={(id) => { pickWs(id); refetch(); }} /> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} wsName={wsName} go={setTab} />}
          {tab === 'assets' && <Assets ws={ws} onCrumb={setCrumb} onGraph={openGraph} />}
          {tab === 'findings' && <Findings ws={ws} onCrumb={setCrumb} onGraph={openGraph} />}
          {tab === 'risk' && <div className="space-y-3"><RiskIntelligence ws={ws} /><RiskPolicies ws={ws} /></div>}
          {tab === 'correlation' && <CorrelationCenter ws={ws} />}
          {tab === 'graph' && <div className="space-y-3"><GraphCanvas ws={ws} root={graphRoot?.id ?? null} rootKind={graphRoot?.kind ?? 'asset'} setRoot={rootGraph} /><RelationshipBrowser ws={ws} /></div>}
          {tab === 'identities' && <IdentityExplorer ws={ws} />}
          {tab === 'merges' && <MergeReview ws={ws} />}
          {tab === 'evidence' && <Evidence ws={ws} />}
          {tab === 'ingestion' && <Ingestion ws={ws} advanced={advanced} />}
          {tab === 'events' && <Events ws={ws} />}
          {tab === 'operations' && <OperationsHealth ws={ws} />}
          {tab === 'settings' && <div className="space-y-3"><IntelligenceSettings ws={ws} /><AiAuditLog ws={ws} /></div>}
          {tab === 'quality' && <><Quality ws={ws} /><div className="mt-3"><QualityIssues ws={ws} /></div></>}
        </main>
      )}
      <ConfirmDialog
        open={confirmDeleteWs}
        title={`Delete workspace "${wsName ?? ''}"?`}
        confirmLabel={deleteWs.isPending ? 'Deleting…' : 'Delete workspace'}
        tone="danger"
        busy={deleteWs.isPending}
        onCancel={() => setConfirmDeleteWs(false)}
        onConfirm={() => deleteWs.mutate()}
      >
        <p>
          This removes the workspace and its membership. Scans, findings and other data are never deleted — if this
          workspace owns any Intelligence Core data sources, that ownership is released so another workspace can pick
          them up.
        </p>
        <p className="tz-muted" style={{ marginTop: 8 }}>
          Only the workspace owner or a platform admin can do this, and it cannot be undone.
        </p>
      </ConfirmDialog>
    </div>
  );
}

/** Saved-view adapter for PagedList: persisted server-side per user and workspace. */
const viewsFor = (ws: string, screen: string) => ({
  load: async () => (await intelligenceApi.views(ws, screen)).items.map((v) => ({ id: v.view_id, name: v.name, definition: v.definition })),
  save: (name: string, definition: Record<string, any>) => intelligenceApi.saveView(ws, screen, name, definition),
  remove: (id: string) => intelligenceApi.deleteView(ws, id),
});

// ---------------------------------------------------------------- Overview
/** No workspace yet: create one right here (intelligence data is always scoped to a workspace). */
function CreateWorkspace({ onCreated }: { onCreated: (id: string) => void }) {
  const toast = useUIStore((s) => s.addToast);
  const [name, setName] = useState('');
  const create = useMutation({
    mutationFn: () => workspacesApi.create({ name: name.trim() }),
    onSuccess: (w) => { toast('Workspace created', 'success'); onCreated(w.workspace_id); },
    onError: (e: Error) => toast(e.message || 'Could not create the workspace', 'error'),
  });
  return (
    <GlassCard>
      <h2 className="text-lg font-heading text-text-primary">Create your first workspace</h2>
      <p className="mt-1 text-sm text-text-secondary">Everything in Intelligence Core (assets, findings, evidence, relationships) belongs to one workspace, and the server enforces that membership. Create one, then bring your scan data in.</p>
      <form className="mt-3 flex flex-wrap items-center gap-2" onSubmit={(e) => { e.preventDefault(); if (name.trim()) create.mutate(); }}>
        <input aria-label="Workspace name" placeholder="Workspace name, for example Production" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} className="w-72 rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
        <button type="submit" disabled={!name.trim() || create.isPending} className="rounded border border-accent/40 px-4 py-1.5 text-sm text-accent disabled:opacity-50">{create.isPending ? 'Creating…' : 'Create workspace'}</button>
      </form>
    </GlassCard>
  );
}

const SRC_COLORS = ['var(--accent)', 'var(--blue)', 'var(--violet)', 'var(--green)', 'var(--amber)', 'var(--gold)'];
const SEV_COLOR: Record<string, string> = { critical: '#F65466', high: '#FB923C', medium: '#F7B540', low: '#34D399', info: '#60A5FA', unknown: '#7B8BA5' };
const niceId = (id: string) => id.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());

function Overview({ ws, wsName, go }: { ws: string; wsName?: string; go: (t: Tab) => void }) {
  const { data: o, isLoading, error, refetch } = useQuery({ queryKey: ['ic', ws, 'overview'], queryFn: () => intelligenceApi.overview(ws), refetchInterval: 20000 });
  const ready = useQuery({ queryKey: ['ic', ws, 'readiness'], queryFn: () => intelligenceApi.readiness(ws), refetchInterval: 30000 });
  const graph = useQuery({ queryKey: ['ic', ws, 'globe'], queryFn: () => intelligenceApi.graphQuery(ws, { limit: 200 }), staleTime: 60_000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !o) return <ErrorBox error={error} onRetry={() => refetch()} />;
  // An empty workspace gets the guided first run instead of a screen of zeros.
  if (o.assets_total === 0 && o.findings_total === 0 && o.evidence_total === 0) return <GetStarted ws={ws} workspaceName={wsName} go={(t) => go(t)} />;
  const fresh = (ready.data?.items ?? []).filter((i) => i.runnable && !i.running);
  const sum = (m: Record<string, number>) => Object.values(m).reduce((a, b) => a + b, 0);
  const na = <span className="text-base text-text-secondary">n/a</span>;

  // Left of the flow: where the data came from (records ingested per source). Right: what it became (findings by severity).
  const fromSources = (ready.data?.items ?? []).filter((i) => i.records_ingested > 0)
    .map((i, k) => ({ id: i.adapter_id, label: niceId(i.adapter_id), value: i.records_ingested, color: SRC_COLORS[k % SRC_COLORS.length], sub: i.state === 'new_data' ? 'more data waiting' : undefined }));
  const left = fromSources.length ? fromSources : Object.entries(o.assets_by_type).map(([k, v], i) => ({ id: k, label: k.replace(/_/g, ' '), value: v, color: SRC_COLORS[i % SRC_COLORS.length] }));
  const right = ['critical', 'high', 'medium', 'low', 'info', 'unknown'].filter((s) => o.findings_by_severity[s]).map((s) => ({ id: s, label: s, value: o.findings_by_severity[s], color: SEV_COLOR[s] }));
  const types = Object.entries(o.assets_by_type).sort((a, b) => b[1] - a[1]);
  const assetWheel = types.map(([k, v], i) => ({ id: k, label: k.replace(/_/g, ' '), value: v, color: SRC_COLORS[i % SRC_COLORS.length] }));
  const verif = [
    { id: 'verified', label: 'Verified', value: o.findings_verified, color: 'var(--green)' },
    { id: 'unverified', label: 'Unverified', value: o.findings_unverified, color: 'var(--amber)' },
  ];

  return (
    <div className="console-stack">
      {fresh.length > 0 && (
        <div role="status" className="rounded-lg border border-amber-400/35 bg-amber-500/10 p-3 text-xs text-amber-200">
          {fresh.length} data source(s) have data that is not in this workspace yet ({fresh.map((i) => i.adapter_id).join(', ')}).{' '}
          <button type="button" className="underline" onClick={() => go('ingestion')}>Open Data Sources</button> to bring it in.
        </div>
      )}
      <Panel tone="accent" title="Source-to-Finding Flow" icon={Network} aside={<span>{o.findings_active} active findings</span>}>
        <FlowDiagram left={left} right={right.length ? right : [{ id: 'none', label: 'no findings', value: 0, color: 'var(--muted)' }]} coreLabel="Canonical assets" coreValue={o.assets_total}
          coreSub={`${o.findings_total} findings · ${o.relationships_total} relationships`} leftTitle="Data sources" rightTitle="Findings by severity" height={380}
          onNodeClick={(side) => go(side === 'left' ? 'ingestion' : side === 'right' ? 'findings' : 'assets')} />
      </Panel>

      {(graph.data?.nodes?.length ?? 0) > 1 && (() => {
        const typeIdx = new Map<string, number>();
        const nodes = graph.data!.nodes.map((n) => {
          if (!typeIdx.has(n.type)) typeIdx.set(n.type, typeIdx.size);
          return { id: n.id, label: `${n.type.replace(/_/g, ' ')}: ${n.label}`, size: n.kind === 'finding' ? 1.2 : 1,
            color: n.kind === 'finding' ? (SEV_COLOR[n.severity ?? 'unknown'] ?? SEV_COLOR.unknown) : SRC_COLORS[(typeIdx.get(n.type) as number) % SRC_COLORS.length] };
        });
        const edges = (graph.data!.edges ?? []).map((e) => ({ source: e.source_id, target: e.target_id }));
        return (
          <Panel title="Relationship globe" icon={Network} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('graph')}>Open Relationship Graph</button>}
            subtitle={`${nodes.length} assets and findings, ${edges.length} relationships. Drag to turn, hover for a name, click to open the graph. Position on the globe has no meaning (it is not geography).`}>
            <AssetGlobe nodes={nodes} edges={edges} height={440} onNodeClick={() => go('graph')} summary={`Relationship globe: ${nodes.length} nodes, ${edges.length} links`} />
          </Panel>
        );
      })()}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <Panel title="Asset inventory" icon={Layers} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('assets')}>Open Asset Explorer</button>}>
          <div className="cc-hero">
            <ArcSelector ariaLabel="Asset types" selected="" onSelect={() => go('assets')}
              items={[{ id: 'all', label: 'All assets', value: o.assets_total }, ...types.slice(0, 5).map(([k, v], i) => ({ id: k, label: k.replace(/_/g, ' '), value: v, color: SRC_COLORS[i % SRC_COLORS.length] }))]} />
            <RadialWheel segments={assetWheel} centerValue={o.assets_total} centerLabel="assets" centerSub={`${types.length} types`} height={340} onSegmentClick={() => go('assets')} />
          </div>
        </Panel>
        <Panel title="Finding confidence" icon={ShieldCheck} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('findings')}>Open findings</button>}>
          <RadialWheel segments={verif} centerValue={o.findings_total} centerLabel="findings" centerSub={`${o.findings_verified} verified`} height={300} onSegmentClick={() => go('findings')} emptyLabel="No findings yet." />
          <ul className="cc-list mt-3">
            <li><span>High-risk assets</span><b>{o.high_risk_assets ?? na}</b></li>
            <li><span>Correlation groups</span><b>{o.correlation_groups ?? na}</b></li>
          </ul>
        </Panel>
      </div>

      <div className="cc-kpi-strip">
        <StatTile label="Relationships" value={o.relationships_total} icon={Network} tone="blue" hint={Object.entries(o.relationships_by_status).map(([k, v]) => `${v} ${k}`).join(', ') || undefined} onClick={() => go('graph')} />
        <StatTile label="Evidence items" value={o.evidence_total} icon={FileCheck2} tone="violet" hint={`${o.evidence_integrity_failures} integrity failures`} onClick={() => go('evidence')} />
        <StatTile label="Ingestion success" value={o.ingestion_success_rate == null ? na : `${Math.round(o.ingestion_success_rate * 100)}%`} icon={Activity} tone={o.ingestion_failed ? 'amber' : 'green'} hint={`${sum(o.ingestion_batches)} batches, ${o.ingestion_failed} failed/partial`} onClick={() => go('ingestion')} />
        <StatTile label="Data quality issues" value={o.data_quality_issues} icon={AlertTriangle} tone={o.data_quality_issues ? 'amber' : 'green'} onClick={() => go('quality')} />
        <StatTile label="Events pending / dead" value={`${o.events_by_status.pending ?? 0} / ${o.events_by_status.dead ?? 0}`} icon={Zap} tone={(o.events_by_status.dead ?? 0) ? 'red' : 'accent'} onClick={() => go('events')} />
      </div>
    </div>
  );
}
// ---------------------------------------------------------------- Assets
function Assets({ ws, onCrumb, onGraph }: { ws: string; onCrumb: (c: string | null) => void; onGraph: (id: string) => void }) {
  const [sel, setSel] = useState<IcAsset | null>(null);
  useEffect(() => { onCrumb(sel?.display_name ?? null); }, [sel, onCrumb]);
  const cols: Col<IcAsset>[] = [
    { header: 'Asset', sort: 'display_name', cell: (a) => <span className="break-all">{a.display_name}</span>, exportValue: (a) => a.display_name },
    { header: 'Type', sort: 'asset_type', cell: (a) => a.asset_type.replace(/_/g, ' '), exportValue: (a) => a.asset_type },
    { header: 'Lifecycle', sort: 'lifecycle_status', cell: (a) => <StatusBadge value={a.lifecycle_status} />, exportValue: (a) => a.lifecycle_status },
    { header: 'Findings', cell: (a) => a.finding_count ?? 0, exportValue: (a) => a.finding_count ?? 0 },
    { header: 'Last observed', sort: 'last_seen', cell: (a) => <span className="text-xs">{fmt(a.last_seen)}</span>, exportValue: (a) => a.last_seen },
  ];
  return (
    <>
      <PagedList<IcAsset> queryKey={['ic', ws, 'assets']} defaultSort="last_seen" exportName="intelligence-assets" onSelect={setSel} columns={cols} columnToggle views={viewsFor(ws, 'assets')}
        fetcher={(p) => intelligenceApi.assets(ws, { q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc ?? true, asset_type: p.extra?.asset_type || undefined, lifecycle: p.extra?.lifecycle || undefined })}
        filters={[{ key: 'asset_type', label: 'Type', options: ['domain', 'subdomain', 'ip_address', 'hostname', 'url', 'web_application', 'network_service', 'repository', 'source_file', 'software_package', 'container_image', 'cloud_resource', 'mobile_application', 'binary_artifact', 'identity'].map((t) => ({ value: t, label: t.replace(/_/g, ' ') })) },
                  { key: 'lifecycle', label: 'Lifecycle', options: ['discovered', 'active', 'inactive', 'unreachable', 'retired', 'unknown'].map((t) => ({ value: t, label: t })) }]} />
      {sel && <AssetDrawer key={sel.asset_id} ws={ws} id={sel.asset_id} onClose={() => setSel(null)} onGraph={onGraph} />}
    </>
  );
}

function AssetDrawer({ ws, id, onClose, onGraph }: { ws: string; id: string; onClose: () => void; onGraph: (id: string) => void }) {
  const a = useQuery({ queryKey: ['ic', ws, 'asset', id], queryFn: () => intelligenceApi.asset(ws, id) });
  const [section, setSection] = useState<AssetSection | 'summary'>('summary');
  const [finding, setFinding] = useState<string | null>(null);
  const d = a.data;
  if (finding) return <FindingDrawer ws={ws} id={finding} onClose={() => setFinding(null)} onGraph={onGraph} />;
  return (
    <Drawer title={d?.display_name ?? 'Asset'} onClose={onClose}>
      {a.error ? <ErrorBox error={a.error} onRetry={() => a.refetch()} /> : a.isLoading || !d ? <LoadingSpinner /> : (
        <>
          <TabRail ariaLabel="Asset sections" active={section} onChange={(s) => setSection(s as AssetSection | 'summary')} tabs={[{ id: 'summary', label: 'Summary' }, ...ASSET_SECTIONS]} />
          <div className="mt-3">{section !== 'summary' && <AssetSectionView ws={ws} id={id} section={section} onFinding={setFinding} />}</div>
          {section === 'summary' && <>
          <dl>
            <KV label="Asset id"><span className="inline-flex items-center gap-2"><code className="break-all text-xs">{id}</code><CopyButton text={id} label="Copy" /></span></KV>
            <KV label="Type">{d.asset_type.replace(/_/g, ' ')}</KV><KV label="Canonical key"><code className="break-all text-xs">{d.canonical_key}</code></KV>
            <KV label="Lifecycle"><StatusBadge value={d.lifecycle_status} /></KV><KV label="First seen">{fmt(d.first_seen)}</KV><KV label="Last observed">{fmt(d.last_seen)}</KV>
          </dl>
          <button type="button" className="mt-2 text-sm text-accent underline" onClick={() => onGraph(id)}>Explore relationships</button>
          <h3 className="mb-1 mt-4 text-sm font-medium">Source engines</h3>
          <ul className="space-y-1 text-xs">{(d.sources ?? []).map((s, i) => <li key={i}><Badge>{s.source_engine}</Badge> <code>{s.source_table}#{s.source_id}</code> <span className="text-text-secondary">ingested {fmt(s.last_ingested_at)}</span></li>)}</ul>
          <h3 className="mb-1 mt-4 text-sm font-medium">Identifiers</h3>
          <ul className="text-xs">{(d.identifiers ?? []).map((i) => <li key={i.id_type + i.id_value}>{i.id_type}: <code>{i.id_value}</code></li>)}</ul>
          {(d as any).merged_into && <p className="mt-3 text-xs text-amber-300">Merged into another asset (approved merge). Reverse it under Merge Review to separate them.</p>}
          {((d as any).merged_asset_ids?.length ?? 0) > 0 && <p className="mt-3 text-xs text-text-secondary">Includes {(d as any).merged_asset_ids.length} merged asset(s): their findings and evidence appear here.</p>}
          <EntityCorrelations ws={ws} kind="asset" id={id} />
          <AiPanel ws={ws} purpose="summarize_asset" entityId={id} />
          </>}
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- Findings
function Findings({ ws, onCrumb, onGraph }: { ws: string; onCrumb: (c: string | null) => void; onGraph: (id: string) => void }) {
  const [sel, setSel] = useState<IcFinding | null>(null);
  const { has } = usePermissions();
  useEffect(() => { onCrumb(sel?.title ?? null); }, [sel, onCrumb]);
  /** Applies the change finding by finding through the same lifecycle rules as the single-item action; reports every refusal. */
  const bulkStatus = async (rows: IcFinding[], to: string, needComment = false): Promise<string> => {
    let comment: string | undefined;
    if (needComment) {
      const c = window.prompt(`Justification for ${rows.length} finding(s) → ${to.replace(/_/g, ' ')} (required)`);
      if (!c?.trim()) throw new Error('A justification is required');
      comment = c.trim();
    }
    let ok = 0; const failed: string[] = [];
    for (const r of rows) {
      try { await intelligenceApi.setStatus(ws, r.finding_id, to, comment, r.version); ok += 1; } catch (e) { failed.push(`${r.title.slice(0, 30)}: ${(e as Error).message}`); }
    }
    if (failed.length) throw new Error(`${ok} updated, ${failed.length} refused: ${failed.slice(0, 2).join('; ')}${failed.length > 2 ? '…' : ''}`);
    return `${ok} finding(s) set to ${to.replace(/_/g, ' ')}`;
  };
  const cols: Col<IcFinding>[] = [
    { header: 'Severity', sort: 'severity_rank', cell: (f) => <Badge tone={SEV[f.severity]}>{f.severity}</Badge>, exportValue: (f) => f.severity },
    { header: 'Title', sort: 'title', cell: (f) => f.title, exportValue: (f) => f.title },
    { header: 'Category', sort: 'category', cell: (f) => f.category.replace(/_/g, ' '), exportValue: (f) => f.category },
    { header: 'Verification', cell: (f) => <StatusBadge value={f.verification_status} />, exportValue: (f) => f.verification_status },
    { header: 'Lifecycle', sort: 'lifecycle_status', cell: (f) => <StatusBadge value={f.lifecycle_status} />, exportValue: (f) => f.lifecycle_status },
    { header: 'Source', cell: (f) => f.source_engine, exportValue: (f) => f.source_engine },
    { header: 'Last seen', sort: 'last_seen', cell: (f) => <span className="text-xs">{fmt(f.last_seen)}</span>, exportValue: (f) => f.last_seen },
  ];
  return (
    <>
      <PagedList<IcFinding> queryKey={['ic', ws, 'findings']} defaultSort="severity_rank" exportName="intelligence-findings" onSelect={setSel} columns={cols} columnToggle views={viewsFor(ws, 'findings')}
        rowId={(f) => f.finding_id}
        bulkActions={[
          { label: 'Mark triaged', disabled: !has(INTELLIGENCE_PERMISSIONS.triage), hint: 'Only findings that may move to triaged are changed; others are reported.', run: (rows) => bulkStatus(rows, 'triaged') },
          { label: 'Mark false positive…', disabled: !has(INTELLIGENCE_PERMISSIONS.triage), hint: 'Requires a justification', run: (rows) => bulkStatus(rows, 'false_positive', true) },
          { label: 'Accept risk…', disabled: !has(INTELLIGENCE_PERMISSIONS.triage), hint: 'Requires a justification', run: (rows) => bulkStatus(rows, 'accepted_risk', true) },
        ]}
        fetcher={(p) => intelligenceApi.findings(ws, { q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, severity: p.extra?.severity || undefined, status: p.extra?.status || undefined, verification: p.extra?.verification || undefined })}
        filters={[{ key: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low', 'info', 'unknown'].map((s) => ({ value: s, label: s })) },
                  { key: 'status', label: 'Lifecycle', options: STATUSES.map((s) => ({ value: s, label: s.replace(/_/g, ' ') })) },
                  { key: 'verification', label: 'Verification', options: ['unverified', 'confirmed', 'failed_verification'].map((s) => ({ value: s, label: s.replace(/_/g, ' ') })) }]} />
      {sel && <FindingDrawer ws={ws} id={sel.finding_id} onClose={() => setSel(null)} onGraph={onGraph} />}
    </>
  );
}

function FindingDrawer({ ws, id, onClose, onGraph }: { ws: string; id: string; onClose: () => void; onGraph: (id: string) => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [comment, setComment] = useState('');
  const { data: f, isLoading, error, refetch } = useQuery({ queryKey: ['ic', ws, 'finding', id], queryFn: () => intelligenceApi.finding(ws, id) });
  const mut = useMutation({
    mutationFn: (to: string) => intelligenceApi.setStatus(ws, id, to, comment || undefined, f?.version),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); setComment(''); toast('Lifecycle updated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Update failed', 'error'),
  });
  const can = has(INTELLIGENCE_PERMISSIONS.triage);
  return (
    <Drawer title={f?.title ?? 'Finding'} onClose={onClose}>
      {error ? <ErrorBox error={error} onRetry={() => refetch()} /> : isLoading || !f ? <LoadingSpinner /> : (
        <>
          <dl>
            <KV label="Severity"><Badge tone={SEV[f.severity]}>{f.severity}</Badge></KV><KV label="Verification"><StatusBadge value={f.verification_status} /></KV>
            <KV label="Confidence">{f.confidence}</KV><KV label="Lifecycle"><StatusBadge value={f.lifecycle_status} /></KV><KV label="Source engine">{f.source_engine}</KV>
            <KV label="Asset">{f.asset ? <button type="button" className="break-all text-accent underline" onClick={() => onGraph(f.asset!.asset_id)}>{f.asset.display_name}</button> : '-'}</KV>
            <KV label="First / last seen">{fmt(f.first_seen)} / {fmt(f.last_seen)}</KV>
            <KV label="References">{(f.refs ?? []).map((r) => r.ref_value).join(', ') || '-'}</KV>
          </dl>
          {f.description && <p className="mt-2 whitespace-pre-line text-sm">{f.description}</p>}
          <h3 className="mb-1 mt-4 text-sm font-medium">Source occurrences ({f.occurrences?.length ?? 0})</h3>
          <ul className="space-y-1 text-xs">{(f.occurrences ?? []).map((o) => <li key={o.occurrence_id}><Badge>{o.source_engine}</Badge> <code>{o.source_table}#{o.source_id}</code> {fmt(o.observed_at)}</li>)}</ul>
          <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
          <FindingEvidence ws={ws} id={id} />
          <h3 className="mb-1 mt-4 text-sm font-medium">Lifecycle history</h3>
          <ul className="space-y-1 text-xs">{(f.history ?? []).map((h, i) => <li key={i}>{fmt(h.created_at)}: {h.from_status ?? 'start'} → <b>{h.to_status}</b> by {h.actor}{h.comment ? ` (${h.comment})` : ''}</li>)}</ul>
          <h3 className="mb-1 mt-4 text-sm font-medium">Change lifecycle</h3>
          {!can && <p className="mb-2 text-xs text-text-secondary">Requires the intelligence:triage permission.</p>}
          <input aria-label="Justification" placeholder="Justification (required for false positive / accepted risk)" value={comment} onChange={(e) => setComment(e.target.value)} disabled={!can} maxLength={2000} className="mb-2 w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm disabled:opacity-50" />
          <div className="flex flex-wrap gap-2 text-xs">{(f.allowed_transitions ?? []).map((s) => <button key={s} type="button" disabled={!can || mut.isPending} onClick={() => mut.mutate(s)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">{s.replace(/_/g, ' ')}</button>)}
            {!(f.allowed_transitions ?? []).length && <span className="text-text-secondary">No transitions available from this state.</span>}</div>
          <EntityCorrelations ws={ws} kind="finding" id={id} />
          <AiPanel ws={ws} purpose="explain_finding" entityId={id} />
        </>
      )}
    </Drawer>
  );
}

function EvidenceBody({ ws, id }: { ws: string; id: string }) {
  const { data, isLoading } = useQuery({ queryKey: ['ic', ws, 'evidence', id], queryFn: () => intelligenceApi.evidence(ws, id) });
  return isLoading ? <LoadingSpinner size="sm" /> : <pre className="mt-1 max-h-48 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{data?.content}{data?.truncated ? '\n…[stored truncated]' : ''}</pre>;
}

// ---------------------------------------------------------------- Evidence
function Evidence({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const [sel, setSel] = useState<IcEvidence | null>(null);
  const { has } = usePermissions();
  const download = async (id: string) => {
    try {
      const text = await apiClient.get<string>(`/intelligence/evidence/${id}/download`, { params: { workspace_id: ws }, responseType: 'text', transformResponse: (d: string) => d });
      downloadBlob(text, `evidence-${id}.txt`, 'text/plain;charset=utf-8');
      toast('Download recorded in the audit log', 'success');
    } catch (e) { toast((e as Error).message || 'Download failed', 'error'); }
  };
  const verify = useMutation({
    mutationFn: (id: string) => intelligenceApi.verifyEvidence(ws, id),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast(`Integrity ${r.integrity_status}`, r.integrity_status === 'verified' ? 'success' : 'error'); },
    onError: (e: Error) => toast(e.message || 'Verification failed', 'error'),
  });
  const cols: Col<IcEvidence>[] = [
    { header: 'Type', sort: 'evidence_type', cell: (e) => e.evidence_type, exportValue: (e) => e.evidence_type },
    { header: 'Hash (SHA-256)', cell: (e) => <code className="text-xs" title={e.content_hash}>{e.content_hash.slice(0, 16)}</code>, exportValue: (e) => e.content_hash },
    { header: 'Size', sort: 'size_bytes', cell: (e) => `${e.size_bytes} B${e.truncated ? ' (truncated)' : ''}`, exportValue: (e) => e.size_bytes },
    { header: 'Integrity', cell: (e) => <StatusBadge value={e.integrity_status} />, exportValue: (e) => e.integrity_status },
    { header: 'Collected', sort: 'collected_at', cell: (e) => <span className="text-xs">{fmt(e.collected_at)}</span>, exportValue: (e) => e.collected_at },
    { header: '', cell: (e) => <button type="button" className="text-xs text-accent underline" onClick={(ev) => { ev.stopPropagation(); verify.mutate(e.evidence_id); }}>Verify</button> },
  ];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">Evidence is redacted before it is stored and hashed, so what you see is exactly what the hash covers. Secrets (tokens, passwords, keys) are never stored or previewed.</p></GlassCard>
      <PagedList<IcEvidence> queryKey={['ic', ws, 'evidence']} defaultSort="collected_at" exportName="intelligence-evidence" onSelect={setSel} columns={cols} searchable={false}
        fetcher={(p) => intelligenceApi.evidenceList(ws, { limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc ?? true, integrity: p.extra?.integrity || undefined })}
        filters={[{ key: 'integrity', label: 'Integrity', options: ['verified', 'failed', 'unverified'].map((s) => ({ value: s, label: s })) }]} />
      {sel && (
        <Drawer title={`${sel.evidence_type} evidence`} onClose={() => setSel(null)}>
          <dl><KV label="SHA-256"><code className="break-all text-xs">{sel.content_hash}</code></KV><KV label="Classification">{sel.classification}</KV><KV label="Integrity"><StatusBadge value={sel.integrity_status} /></KV></dl>
          {sel.integrity_status === 'expired' ? <p className="my-2 text-xs text-text-secondary">Content was removed by the retention policy. The hash and links are kept as proof it existed.</p> : <EvidenceBody ws={ws} id={sel.evidence_id} />}
          <button type="button" disabled={!has(INTELLIGENCE_PERMISSIONS.triage) || sel.integrity_status === 'expired'} onClick={() => download(sel.evidence_id)} className="mt-3 rounded border border-veil/20 px-3 py-1 text-xs disabled:opacity-40">Download (audited)</button>
          {!has(INTELLIGENCE_PERMISSIONS.triage) && <p className="mt-1 text-xs text-text-secondary">Downloading requires intelligence:triage.</p>}
        </Drawer>
      )}
    </>
  );
}

// ---------------------------------------------------------------- Ingestion
function Ingestion({ ws, advanced }: { ws: string; advanced: boolean }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const can = has(INTELLIGENCE_PERMISSIONS.ingest);
  const [assign, setAssign] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const adapters = useQuery({ queryKey: ['ic', 'adapters'], queryFn: () => intelligenceApi.adapters() });
  const jobs = useQuery({ queryKey: ['ic', ws, 'jobs'], queryFn: () => intelligenceApi.jobs(ws, { limit: 20 }), refetchInterval: (q: any) => (q?.state?.data?.items?.some((b: IcBatch) => b.status === 'running') ? 1500 : false) });
  const refresh = () => qc.invalidateQueries({ queryKey: ['ic', ws] });
  const sources = useQuery({ queryKey: ['ic', ws, 'sources'], queryFn: () => intelligenceApi.sources(ws) });
  const ownedHere = (table: string) => !!sources.data?.items.find((s) => s.source_table === table && s.owned_by_this_workspace);
  const run = useMutation({ mutationFn: (id: string) => intelligenceApi.runIngestion(ws, id, assign), onSuccess: refresh, onError: (e: Error) => toast(e.message || 'Could not start ingestion', 'error') });
  const resume = useMutation({ mutationFn: (id: string) => intelligenceApi.runResumable(ws, id, assign),onSuccess: refresh, onError: (e: Error) => toast(e.message || 'Could not start ingestion', 'error') });
  const retry = useMutation({ mutationFn: (id: string) => intelligenceApi.retryJob(ws, id, assign), onSuccess: refresh, onError: (e: Error) => toast(e.message || 'Retry failed', 'error') });
  return (
    <div className="space-y-3">
      <GlassCard>
        <h3 className="mb-1 text-sm font-medium">Data sources</h3>
        <p className="mb-3 text-xs text-text-secondary">Intelligence Core reads what the platform&apos;s scanners and audits already stored. Each source below shows how much data exists, how much is already here, and what to do next. Ingesting is always safe to repeat.</p>
        <SourceReadiness ws={ws} />
      </GlassCard>
      {advanced && <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Adapters (advanced: incremental and per-adapter control)</h3>
        <p className="mb-2 text-xs text-text-secondary">Adapters exist only for engines that exist in this platform. Re-running is always safe: records are matched by canonical identity, never duplicated.</p>
        <label className="mb-3 flex items-center gap-2 text-xs"><input type="checkbox" checked={assign} onChange={(e) => setAssign(e.target.checked)} /> Assign sources that nobody owns yet to this workspace when I run them (audited). A table owned by another workspace is never taken; manage ownership under Settings.</label>
        {adapters.isLoading ? <LoadingSpinner size="sm" /> : adapters.error ? <ErrorBox error={adapters.error} /> : (
          <ul className="space-y-2">{adapters.data!.items.map((a) => (
            <li key={a.adapter_id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-veil/10 p-2 text-sm">
              <div><b>{a.adapter_id}</b> <span className="text-xs text-text-secondary">← {a.source_table}</span><div className="text-xs text-text-secondary">{a.description}</div>
                <div className="text-[11px] text-text-secondary">{a.workspace_scoped ? 'Source is workspace-scoped: only this workspace\'s rows are read.' : 'Source has no workspace attribution: requires the confirmation above.'}</div></div>
              <span className="flex gap-2">
                <button type="button" disabled={!can || run.isPending || (a.requires_assign_unscoped && !assign && !ownedHere(a.source_table))} onClick={() => run.mutate(a.adapter_id)} className="rounded border border-accent/40 px-3 py-1.5 text-sm text-accent disabled:opacity-40">Run ingestion</button>
                <button type="button" title="Only rows changed since the last completed run" disabled={!can || resume.isPending || (a.requires_assign_unscoped && !assign && !ownedHere(a.source_table))} onClick={() => resume.mutate(a.adapter_id)} className="rounded border border-veil/20 px-3 py-1.5 text-sm disabled:opacity-40">Resume (incremental)</button>
              </span>
            </li>))}</ul>
        )}
        {!can && <p className="mt-2 text-xs text-text-secondary">Running ingestion requires intelligence:ingest.</p>}
      </GlassCard>}
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Recent batches</h3>
        {jobs.isLoading ? <LoadingSpinner size="sm" /> : jobs.error ? <ErrorBox error={jobs.error} onRetry={() => jobs.refetch()} /> : !jobs.data?.items.length ? <Empty>No ingestion batches yet.</Empty> : (
          <ul className="space-y-2">{jobs.data.items.map((b) => (
            <li key={b.batch_id} className="rounded border border-veil/10 p-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2"><span><b>{b.adapter_id}</b> <StatusBadge value={b.status} /> <span className="text-text-secondary">{fmt(b.started_at)}</span></span>
                <span className="flex gap-3"><button type="button" onClick={() => setJobId(b.batch_id)} className="text-accent underline">Job status</button>
                {(b.status === 'failed' || b.status === 'partial') && <button type="button" disabled={!can} onClick={() => retry.mutate(b.batch_id)} className="text-accent underline disabled:opacity-40">Retry</button>}</span></div>
              <div className="mt-1 text-text-secondary">ok {b.counts.records_ok ?? 0} · failed {b.counts.records_failed ?? 0} · assets +{b.counts.assets_created ?? 0} · findings +{b.counts.findings_created ?? 0} · relationships +{b.counts.relationships_created ?? 0} · evidence +{b.counts.evidence_created ?? 0} · warnings {b.counts.warnings ?? 0}</div>
              {b.errors.slice(0, 3).map((e, i) => <div key={i} className="text-red-300">{e.source_id}: {e.error}</div>)}
            </li>))}</ul>
        )}
      </GlassCard>
      {advanced && <Checkpoints ws={ws} />}
      {jobId && <JobDrawer ws={ws} id={jobId} onClose={() => setJobId(null)} onRetry={(b) => retry.mutate(b)} canRetry={can} />}
    </div>
  );
}

// ---------------------------------------------------------------- Events
function Events({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const cols: Col<IcEvent>[] = [
    { header: 'Type', sort: 'event_type', cell: (e) => <code className="text-xs">{e.event_type}</code>, exportValue: (e) => e.event_type },
    { header: 'Status', sort: 'status', cell: (e) => <StatusBadge value={e.status} />, exportValue: (e) => e.status },
    { header: 'Attempts', cell: (e) => e.attempts, exportValue: (e) => e.attempts },
    { header: 'Entity', cell: (e) => <span className="text-xs">{e.entity_kind}:{e.entity_id.slice(0, 8)}</span>, exportValue: (e) => `${e.entity_kind}:${e.entity_id}` },
    { header: 'Occurred', sort: 'occurred_at', cell: (e) => <span className="text-xs">{fmt(e.occurred_at)}</span>, exportValue: (e) => e.occurred_at },
    { header: 'Error', cell: (e) => <span className="text-xs text-red-300">{e.last_error}</span>, exportValue: (e) => e.last_error },
    { header: '', cell: () => <span className="text-xs text-accent underline">Open</span> },
  ];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">Events are delivered at-least-once from a transactional outbox with retry/backoff and dead-lettering; consumers must be idempotent. The built-in consumer recalculates risk when findings or assets change; events without a consumer are simply marked processed. See Operations for loop health.</p></GlassCard>
      {sel && <EventDrawer ws={ws} id={sel} onClose={() => setSel(null)} />}
      <PagedList<IcEvent> queryKey={['ic', ws, 'events']} defaultSort="occurred_at" exportName="intelligence-events" columns={cols} searchable={false} onSelect={(e) => setSel(e.event_id)}
        fetcher={(p) => intelligenceApi.events(ws, { limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc ?? true, status: p.extra?.status || undefined, event_type: p.extra?.event_type || undefined })}
        filters={[{ key: 'status', label: 'Status', options: ['pending', 'processed', 'dead'].map((s) => ({ value: s, label: s })) },
                  { key: 'event_type', label: 'Type', options: ['asset.discovered', 'asset.updated', 'finding.created', 'finding.updated', 'relationship.created', 'ingestion.completed', 'ingestion.failed', 'risk.recalculated', 'correlation.created'].map((s) => ({ value: s, label: s })) }]} />
    </>
  );
}

// ---------------------------------------------------------------- Data quality
function Quality({ ws }: { ws: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ic', ws, 'quality'], queryFn: () => intelligenceApi.dataQuality(ws) });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  return (
    <GlassCard>
      <p className="mb-2 text-xs text-text-secondary">Computed from the rows in this workspace. Inconsistent data is reported here, never deleted.</p>
      <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th className="py-2">Check</th><th>Severity</th><th>Affected</th><th>What it means / recommended action</th></tr></thead>
        <tbody>{data.map((c) => (
          <tr key={c.check} className="border-t border-veil/10 align-top"><td className="py-2"><code className="text-xs">{c.check}</code></td><td><Badge tone={c.count ? SEV[c.severity] : toneFor('COMPLETED')}>{c.count ? c.severity : 'ok'}</Badge></td>
            <td>{c.count}{c.capped ? '+' : ''}{c.sample_ids.length ? <div className="text-[11px] text-text-secondary">e.g. {c.sample_ids.slice(0, 2).map((s) => s.slice(0, 8)).join(', ')}</div> : null}</td>
            <td className="text-xs">{c.description}<div className="text-text-secondary">{c.recommended_action}</div></td></tr>))}</tbody></table>
    </GlassCard>
  );
}
