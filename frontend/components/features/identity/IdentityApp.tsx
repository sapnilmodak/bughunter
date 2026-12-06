'use client';

import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { workspacesApi } from '@/lib/api/workspaces';
import { IdBlast, IdChange, IdTask, IdConnector, IdEvaluation, IdFinding, IdGraph, IdPath, IdPrincipal, IDENTITY_PERMISSIONS, identityApi } from '@/lib/api/identity';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Col, Drawer, Empty, ErrorBox, KV, PagedList, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { Activity, Fingerprint, Layers, Network, ShieldAlert } from 'lucide-react';
import { ConsoleHeader, FlowDiagram, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { EvaluationDrawer, EvaluationLookup, ProviderDrawer } from './IdentityExtras';
import { AiExplain, GraphData, GraphView, IdentityJobDrawer, IdentityTaskDrawer, PrincipalPermissions, PrincipalRelationships, PrivilegeFindingDrawer, SimulationDrawer, SimulationLookup } from './IdentityDetail';

type Tab = 'overview' | 'explorer' | 'graph' | 'paths' | 'privileges' | 'blast' | 'whatif' | 'evaluator' | 'connectors';
const TABS: { id: Tab; label: string }[] = [
  { id: 'overview', label: 'Overview' }, { id: 'explorer', label: 'Identity Explorer' }, { id: 'graph', label: 'Unified Attack Graph' }, { id: 'paths', label: 'Attack Paths' },
  { id: 'privileges', label: 'Privilege Intelligence' }, { id: 'blast', label: 'Blast Radius' }, { id: 'whatif', label: 'What-if Simulator' },
  { id: 'evaluator', label: 'Permission Evaluator' }, { id: 'connectors', label: 'Connectors & Jobs' },
];
const IDS = new Set<string>(TABS.map((t) => t.id));
const P = IDENTITY_PERMISSIONS;
const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const short = (k: string) => k.split(':').slice(-1)[0].split('/').slice(-1)[0];
const CLS_TONE: Record<string, string> = { VERIFIED_CONFIGURATION_PATH: 'text-success border-success/40', CONDITIONAL_PATH: 'text-warning border-warning/40', INFERRED_PATH: 'text-high border-high/40', THEORETICAL_PATH: 'text-text-secondary border-theme', INVALIDATED_PATH: 'text-error border-error/40' };
const RES_TONE: Record<string, string> = { ALLOWED: 'text-success border-success/40', DENIED: 'text-error border-error/40', CONDITIONAL: 'text-warning border-warning/40', UNKNOWN: 'text-text-secondary border-theme', NOT_EVALUATED: 'text-text-secondary border-theme' };
const EDGE_COLOR: Record<string, string> = { observed: '#22d3ee', inferred: '#fbbf24', verified: '#34d399' };
const useToast = () => useUIStore((s) => s.addToast);
const Need = ({ perm }: { perm: string }) => <p className="mb-2 text-xs text-text-secondary">Requires the {perm} permission.</p>;
const ClsBadge = ({ c }: { c: string }) => <Badge tone={CLS_TONE[c]}>{c.replace(/_/g, ' ').toLowerCase()}</Badge>;

export function IdentityApp() {
  const [tab, setTabState] = useState<Tab>('overview');
  const [ws, setWs] = useState('');
  const [focus, setFocus] = useState<string | null>(null);   // principal key carried between screens
  useEffect(() => {
    const read = () => { const h = window.location.hash.replace('#', ''); setTabState((IDS.has(h) ? h : 'overview') as Tab); };
    read();
    window.addEventListener('hashchange', read);
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
    return () => window.removeEventListener('hashchange', read);
  }, []);
  const setTab = (t: Tab) => { window.location.hash = t; setTabState(t); };
  const go = (t: Tab, key?: string) => { if (key) setFocus(key); setTab(t); };
  const { data: wsList, isLoading, error, refetch } = useQuery({ queryKey: ['id', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [ws, wsList]);
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Identity Intelligence', TABS.find((t) => t.id === tab)?.label ?? '']}
        title="Identity Command Center"
        icon={Fingerprint}
        subtitle="Who can do what, how access is inherited and where configuration lets one identity reach another. Every relationship carries its source evidence; reachability is derived from collected configuration and is never evidence of misuse."
        pills={<><Pill tone="live" dot>Configuration analysis</Pill><Pill tone="accent">Import mode verified; live collection not run against real tenants</Pill></>}
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => { setWs(e.target.value); try { window.sessionStorage.setItem('ic.ws', e.target.value); } catch { /* ignore */ } }} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <TabRail ariaLabel="Identity sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS.map((t) => ({ id: t.id, label: t.label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. Create one under Workspaces first.</Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} go={go} />}
          {tab === 'explorer' && <Explorer ws={ws} go={go} />}
          {tab === 'graph' && <GraphScreen ws={ws} focus={focus} setFocus={setFocus} />}
          {tab === 'paths' && <Paths ws={ws} focus={focus} />}
          {tab === 'privileges' && <Privileges ws={ws} go={go} />}
          {tab === 'blast' && <Blast ws={ws} focus={focus} setFocus={setFocus} />}
          {tab === 'whatif' && <WhatIf ws={ws} />}
          {tab === 'evaluator' && <Evaluator ws={ws} focus={focus} setFocus={setFocus} />}
          {tab === 'connectors' && <Connectors ws={ws} />}
        </main>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- shared: principal picker
function PrincipalPicker({ ws, value, onPick, label = 'Identity' }: { ws: string; value: string | null; onPick: (k: string) => void; label?: string }) {
  const [q, setQ] = useState('');
  const hits = useQuery({ queryKey: ['id', ws, 'pick', q], queryFn: () => identityApi.principals(ws, { q: q || undefined, limit: 8 }) });
  return (
    <div className="text-sm">
      <label className="text-text-secondary">{label}
        <input aria-label={`Search ${label}`} placeholder="Search by name or id…" value={q} onChange={(e) => setQ(e.target.value)} className="ml-2 w-64 rounded border border-veil/15 bg-transparent px-3 py-1.5" />
      </label>
      {value && <span className="ml-2 text-xs text-text-secondary">selected: <code>{short(value)}</code></span>}
      <ul className="mt-1 text-xs">{(hits.data?.items ?? []).map((p) => <li key={p.node_key}><button type="button" className="text-accent underline" onClick={() => onPick(p.node_key)}>{p.name}</button> <span className="text-text-secondary">{p.provider} · {p.kind}</span></li>)}</ul>
    </div>
  );
}

// ---------------------------------------------------------------- Overview
function Overview({ ws, go }: { ws: string; go: (t: Tab) => void }) {
  const o = useQuery({ queryKey: ['id', ws, 'overview'], queryFn: () => identityApi.overview(ws), refetchInterval: 30000 });
  if (o.isLoading) return <LoadingSpinner />;
  if (o.error || !o.data) return <ErrorBox error={o.error} onRetry={() => o.refetch()} />;
  const d = o.data;
  const na = <span className="text-base text-text-secondary">not analysed</span>;
  const cards: { label: string; value: React.ReactNode; tab: Tab; note?: string }[] = [
    { label: 'Identities (users + service accounts)', value: d.identities_total, tab: 'explorer', note: `${d.groups_and_roles} groups and roles` },
    { label: 'Service accounts', value: d.service_accounts, tab: 'explorer' },
    { label: 'Privileged identities', value: d.privileged_identities ?? na, tab: 'privileges', note: d.privileged_identities == null ? 'run an analysis' : undefined },
    { label: 'Providers connected', value: d.providers_connected.length, tab: 'connectors', note: d.providers_connected.join(', ') || 'none yet' },
    { label: 'Configured relationships', value: d.configured_relationships, tab: 'graph', note: 'unconditional configuration facts' },
    { label: 'Conditional relationships', value: d.conditional_relationships, tab: 'graph', note: 'depend on unevaluated conditions' },
    { label: 'Attack paths', value: d.attack_paths ?? na, tab: 'paths', note: d.attack_paths_by_classification ? Object.entries(d.attack_paths_by_classification).map(([k, v]) => `${v} ${k.replace(/_PATH|_CONFIGURATION/g, '').toLowerCase()}`).join(', ') : undefined },
    { label: 'High-risk findings', value: d.high_risk_findings ?? na, tab: 'privileges', note: 'critical + high, open' },
    { label: 'Collection failures (7 days)', value: d.collection_failures_7d, tab: 'connectors' },
  ];
  const PATH_COLOR: Record<string, string> = { VERIFIED_CONFIGURATION_PATH: '#34D399', CONDITIONAL_PATH: '#F7B540', INFERRED_PATH: '#FB923C', THEORETICAL_PATH: '#60A5FA', INVALIDATED_PATH: '#F65466' };
  const left = [
    { id: 'ids', label: 'Identities', value: d.identities_total, color: 'var(--accent)' },
    { id: 'sa', label: 'Service accounts', value: d.service_accounts, color: 'var(--blue)' },
    { id: 'gr', label: 'Groups and roles', value: d.groups_and_roles, color: 'var(--violet)' },
    { id: 'pr', label: 'Providers', value: d.providers_connected.length, color: 'var(--green)', sub: d.providers_connected.join(', ') || 'none yet' },
  ];
  const right = d.attack_paths_by_classification
    ? Object.entries(d.attack_paths_by_classification).filter(([, v]) => v).map(([k, v]) => ({ id: k, label: k.replace(/_PATH|_CONFIGURATION/g, '').toLowerCase() + ' paths', value: v, color: PATH_COLOR[k] ?? 'var(--muted)' }))
    : [];
  const priv = d.privileged_identities;
  return (
    <div className="console-stack">
      {d.identities_total === 0 && <GlassCard><Empty>Nothing has been collected yet. Open <button type="button" className="text-accent underline" onClick={() => go('connectors')}>Connectors &amp; Jobs</button>, add a connector and submit a provider export.</Empty></GlassCard>}
      <Panel tone="accent" icon={Network} title="Identity-to-path flow" aside={<span>{d.attack_paths ?? 'not analysed'} attack paths</span>}>
        <FlowDiagram left={left} right={right.length ? right : [{ id: 'none', label: d.attack_paths == null ? 'run an analysis' : 'no attack paths', value: 0, color: 'var(--muted)' }]}
          coreLabel="Relationships" coreValue={d.configured_relationships} coreSub={`configured, ${d.conditional_relationships} conditional`} leftTitle="Collected" rightTitle="Attack paths by class" height={360}
          onNodeClick={(side) => go(side === 'left' ? 'explorer' : side === 'right' ? 'paths' : 'graph')} />
      </Panel>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Panel title="Privileged identities" icon={ShieldAlert} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('privileges')}>Privilege Intelligence</button>}>
          <RadialWheel segments={priv == null ? [] : [{ id: 'priv', label: 'privileged', value: priv, color: 'var(--red)' }, { id: 'other', label: 'not privileged', value: Math.max(0, d.identities_total - priv), color: 'var(--green)' }]}
            centerValue={priv ?? '-'} centerLabel="privileged" centerSub={`of ${d.identities_total} identities`} height={300} onSegmentClick={() => go('privileges')} emptyLabel="Run an analysis to classify privileged identities." />
        </Panel>
        <Panel title="Data freshness and graph snapshot" icon={Activity}>
          <ul className="cc-list">{d.data_freshness.map((f) => <li key={f.connector}><span><b>{f.connector}</b> ({f.provider})</span><span className="text-xs text-text-secondary">{f.last_success ? `collected ${fmt(f.last_success)}` : 'never collected'}</span></li>)}{d.data_freshness.length === 0 && <li className="text-text-secondary">No connectors.</li>}</ul>
          <p className="mt-3 text-xs text-text-secondary">{d.snapshot ? `Latest graph snapshot ${d.snapshot.snapshot_id.slice(0, 8)} · ${d.snapshot.counts.nodes} nodes · ${d.snapshot.counts.edges} edges · ${fmt(d.snapshot.created_at)}` : 'No graph snapshot yet (created on first analysis).'}</p>
          <p className="mt-1 text-[11px] text-text-secondary">{d.relationship_note}</p>
        </Panel>
      </div>
      <div className="cc-kpi-strip">
        {cards.map((c) => <StatTile key={c.label} label={c.label} value={c.value} icon={Layers} tone="accent" hint={c.note} onClick={() => go(c.tab)} />)}
      </div>
    </div>
  );
}
// ---------------------------------------------------------------- Identity Explorer
function Explorer({ ws, go }: { ws: string; go: (t: Tab, key?: string) => void }) {
  const [sel, setSel] = useState<IdPrincipal | null>(null);
  const cols: Col<IdPrincipal>[] = [
    { header: 'Identity', cell: (p) => <span className="break-all">{p.name}</span>, exportValue: (p) => p.name },
    { header: 'Provider', cell: (p) => p.provider, exportValue: (p) => p.provider },
    { header: 'Type', cell: (p) => p.kind.replace(/_/g, ' '), exportValue: (p) => p.kind },
    { header: 'Privileged', cell: (p) => (p.privileged == null ? <span className="text-xs text-text-secondary">unknown</span> : p.privileged ? <Badge tone={SEV.high}>yes</Badge> : 'no'), exportValue: (p) => p.privileged },
    { header: 'Collected', cell: (p) => <span className="text-xs">{fmt(p.collected_at)}</span>, exportValue: (p) => p.collected_at },
  ];
  return (
    <>
      <PagedList<IdPrincipal> queryKey={['id', ws, 'principals']} exportName="identity-principals" onSelect={setSel} columns={cols} columnToggle
        fetcher={(p) => identityApi.principals(ws, { q: p.q, limit: p.limit, offset: p.offset, provider: p.extra?.provider || undefined, kind: p.extra?.kind || undefined, privileged: p.extra?.privileged ? p.extra.privileged === 'yes' : undefined })}
        filters={[{ key: 'provider', label: 'Provider', options: ['aws', 'kubernetes', 'linux', 'active_directory', 'entra', 'azure', 'gcp'].map((x) => ({ value: x, label: x.replace('_', ' ') })) }, { key: 'kind', label: 'Type', options: ['user', 'service_account', 'group', 'role'].map((x) => ({ value: x, label: x.replace('_', ' ') })) },
                  { key: 'privileged', label: 'Privileged', options: [{ value: 'yes', label: 'yes' }, { value: 'no', label: 'no' }] }]} emptyHint="No identities collected yet." />
      {sel && <PrincipalDrawer ws={ws} p={sel} onClose={() => setSel(null)} go={go} />}
    </>
  );
}

function PrincipalDrawer({ ws, p, onClose, go }: { ws: string; p: IdPrincipal; onClose: () => void; go: (t: Tab, key?: string) => void }) {
  const d = useQuery({ queryKey: ['id', ws, 'detail', p.node_key], queryFn: () => identityApi.detail(ws, p.node_key) });
  const r = useQuery({ queryKey: ['id', ws, 'risk', p.node_key], queryFn: () => identityApi.risk(ws, p.node_key) });
  const [section, setSection] = useState('summary');
  const x = d.data;
  return (
    <Drawer title={p.name} onClose={onClose}>
      {d.error ? <ErrorBox error={d.error} onRetry={() => d.refetch()} /> : d.isLoading || !x ? <LoadingSpinner /> : (
        <>
          <dl><KV label="Provider">{x.provider}</KV><KV label="Type">{x.kind}</KV><KV label="Id"><code className="break-all text-xs">{x.key}</code></KV><KV label="Collected from">{x.evidence ? `${x.evidence.source} · ${x.evidence.locator}` : '-'}</KV></dl>
          <div className="mt-2 flex gap-3 text-xs"><button type="button" className="text-accent underline" onClick={() => go('paths', p.node_key)}>Attack paths</button><button type="button" className="text-accent underline" onClick={() => go('blast', p.node_key)}>Blast radius</button><button type="button" className="text-accent underline" onClick={() => go('evaluator', p.node_key)}>Evaluate a permission</button><button type="button" className="text-accent underline" onClick={() => go('graph', p.node_key)}>Open in graph</button></div>
          <div className="mt-3"><TabRail ariaLabel="Identity sections of this principal" active={section} onChange={setSection} tabs={[{ id: 'summary', label: 'Risk and coverage' }, { id: 'permissions', label: 'Permissions' }, { id: 'relationships', label: 'Relationships' }]} /></div>
          {section === 'permissions' && <PrincipalPermissions ws={ws} id={p.node_key} />}
          {section === 'relationships' && <PrincipalRelationships ws={ws} id={p.node_key} />}
          {section === 'summary' && <>
          <h3 className="mb-1 mt-4 text-sm font-medium">Risk</h3>
          {r.isLoading ? <LoadingSpinner size="sm" /> : <p className="text-xs">{r.data?.paths.total ?? 0} attack path(s) start here; {r.data?.findings.length ?? 0} finding(s) concern this identity. {r.data?.paths.total === 0 && 'Zero paths means none were found in the last analysis (or no analysis has run).'}</p>}
          <h3 className="mb-1 mt-4 text-sm font-medium">What was not collected</h3>
          <ul className="list-disc pl-5 text-xs text-text-secondary">{x.caveats.map((c) => <li key={c}>{c}</li>)}</ul>
          </>}
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- Background tasks (collect / analyze / blast / simulate)
function TasksPanel({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [open, setOpen] = useState<{ kind: 'task' | 'sim' | 'job'; id: string } | null>(null);
  const q = useQuery({ queryKey: ['id', ws, 'tasks'], queryFn: () => identityApi.tasks(ws, { limit: 10 }), refetchInterval: (query: any) => (query?.state?.data?.items?.some((t: IdTask) => t.status === 'queued' || t.status === 'running') ? 1500 : false) });
  const cancel = useMutation({ mutationFn: (id: string) => identityApi.cancelTask(ws, id), onSuccess: () => { qc.invalidateQueries({ queryKey: ['id', ws] }); toast('Cancellation requested', 'success'); }, onError: (e: Error) => toast(e.message || 'Could not cancel', 'error') });
  const tone: Record<string, string> = { completed: 'text-success border-success/40', failed: 'text-error border-error/40', dead: 'text-error border-error/40', cancelled: 'text-text-secondary border-theme', running: 'text-info border-info/40', queued: 'text-warning border-warning/40' };
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Background tasks</h3>
      <p className="mb-2 text-[11px] text-text-secondary">Tasks run on the server with progress, at most 3 active per workspace, retries with backoff for transient errors (then dead-lettered) and a time limit. Cancelling a running task takes effect at its next stage boundary and discards its partial results.</p>
      {q.isLoading ? <LoadingSpinner size="sm" /> : !q.data?.items.length ? <Empty>No background tasks yet.</Empty> : (
        <ul className="space-y-2 text-xs">{q.data.items.map((t) => (
          <li key={t.task_id} className="rounded border border-veil/10 p-2">
            <div className="flex flex-wrap items-center justify-between gap-2"><span><b>{t.kind}</b> <Badge tone={tone[t.status]}>{t.status}</Badge> <span className="text-text-secondary">{t.progress.stage}{t.attempts > 1 ? ` · attempt ${t.attempts}/${t.max_attempts}` : ''} · {fmt(t.created_at)}</span></span>
              <span className="flex gap-3"><button type="button" className="text-accent hover:underline" onClick={() => setOpen({ kind: 'task', id: t.task_id })}>Status</button>
              {(t.status === 'queued' || t.status === 'running') && <button type="button" disabled={!has(P.analyze) || cancel.isPending || !!t.cancel_requested} onClick={() => { if (window.confirm('Cancel this task? Partial results of a running task are discarded.')) cancel.mutate(t.task_id); }} className="text-accent hover:underline disabled:opacity-40">{t.cancel_requested ? 'cancelling…' : 'Cancel'}</button>}</span></div>
            {t.error && <div className="text-error">{t.error}</div>}
            {t.result && t.status === 'completed' && <div className="text-text-secondary">{t.kind === 'analyze' ? `${t.result.paths} path(s), ${t.result.privilege_findings} finding(s)${t.result.warning ? ' · ' + t.result.warning : ''}` : t.kind === 'collect' ? `${t.result.counts?.nodes ?? 0} nodes, ${t.result.counts?.edges ?? 0} edges` : 'done'}</div>}
          </li>))}</ul>
      )}
      {open?.kind === 'task' && <IdentityTaskDrawer ws={ws} id={open.id} onClose={() => setOpen(null)} onSimulation={(id) => setOpen({ kind: 'sim', id })} onJob={(id) => setOpen({ kind: 'job', id })} />}
      {open?.kind === 'sim' && <SimulationDrawer ws={ws} id={open.id} onClose={() => setOpen(null)} />}
      {open?.kind === 'job' && <IdentityJobDrawer ws={ws} id={open.id} onClose={() => setOpen(null)} />}
    </GlassCard>
  );
}

// ---------------------------------------------------------------- Attack paths
function Paths({ ws, focus }: { ws: string; focus: string | null }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [sel, setSel] = useState<IdPath | null>(null);
  const run = useMutation({
    mutationFn: (start?: string) => identityApi.analyze(ws, start),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['id', ws] }); toast(`Analysis done: ${r.paths} path(s), ${r.privilege_findings} finding(s)`, 'success'); },
    onError: (e: Error) => toast(e.message || 'Analysis failed', 'error'),
  });
  const bg = useMutation({
    mutationFn: (start?: string) => identityApi.submitTask(ws, { kind: 'analyze', start }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['id', ws, 'tasks'] }); toast('Analysis queued in the background', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not queue the analysis', 'error'),
  });
  const cols: Col<IdPath>[] = [
    { header: 'Start', cell: (p) => p.start_name, exportValue: (p) => p.start_name },
    { header: 'Reaches', cell: (p) => <span>{p.target_name}<div className="text-[11px] text-text-secondary">{p.capability}</div></span>, exportValue: (p) => `${p.target_name} (${p.capability})` },
    { header: 'Severity', cell: (p) => <Badge tone={SEV[p.severity]}>{p.severity}</Badge>, exportValue: (p) => p.severity },
    { header: 'Hops', cell: (p) => p.hops, exportValue: (p) => p.hops },
    { header: 'Classification', cell: (p) => <ClsBadge c={p.classification} />, exportValue: (p) => p.classification },
    { header: 'Confidence', cell: (p) => p.confidence.toFixed(2), exportValue: (p) => p.confidence },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="text-xs text-text-secondary">A path is a chain the collected configuration permits. <b>Verified configuration</b> = every step is stated by (or deterministically derived from) provider configuration; <b>conditional</b> = a step depends on a condition that is not evaluated; <b>inferred</b> = a step relies on a permission that lets the actor create access; <b>theoretical</b> = a step needs unknown facts. Shortest is not the same as most realistic.</p>
        <div className="mt-2 flex flex-wrap gap-2">
          <button type="button" disabled={!has(P.analyze) || run.isPending} onClick={() => run.mutate(undefined)} className="rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">{run.isPending ? 'Analysing…' : 'Analyse all identities'}</button>
          <button type="button" disabled={!has(P.analyze) || bg.isPending} onClick={() => bg.mutate(undefined)} className="rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">Analyse all in the background</button>
          {focus && <button type="button" disabled={!has(P.analyze) || run.isPending} onClick={() => run.mutate(focus)} className="rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">Analyse from {short(focus)}</button>}
        </div>
        {!has(P.analyze) && <Need perm={P.analyze} />}
      </GlassCard>
      <TasksPanel ws={ws} />
      <PagedList<IdPath> queryKey={['id', ws, 'paths', focus]} exportName="identity-attack-paths" onSelect={setSel} columns={cols} searchable={false} columnToggle emptyHint="No attack paths. Run an analysis (paths exist only when the configuration permits one)."
        fetcher={(p) => identityApi.paths(ws, { limit: p.limit, offset: p.offset, classification: p.extra?.classification || undefined, severity: p.extra?.severity || undefined, start: focus || undefined })}
        filters={[{ key: 'classification', label: 'Class', options: ['VERIFIED_CONFIGURATION_PATH', 'CONDITIONAL_PATH', 'INFERRED_PATH', 'THEORETICAL_PATH'].map((x) => ({ value: x, label: x.replace(/_/g, ' ').toLowerCase() })) }, { key: 'severity', label: 'Severity', options: ['critical', 'high', 'medium'].map((x) => ({ value: x, label: x })) }]} />
      {sel && <PathDrawer ws={ws} id={sel.path_id} onClose={() => setSel(null)} />}
    </div>
  );
}

function PathDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['id', ws, 'path', id], queryFn: () => identityApi.path(ws, id) });
  const p = q.data;
  return (
    <Drawer title={p ? `${p.start_name} → ${p.target_name}` : 'Attack path'} onClose={onClose}>
      {q.isLoading || !p ? <LoadingSpinner /> : (
        <>
          <dl><KV label="Reaches">{p.capability} <Badge tone={SEV[p.severity]}>{p.severity}</Badge></KV><KV label="Classification"><ClsBadge c={p.classification} /></KV><KV label="Weakest link">{p.weakest_edge}</KV><KV label="Confidence">{p.confidence.toFixed(2)} (min over steps; not a probability of exploitation)</KV></dl>
          <h3 className="mb-1 mt-3 text-sm font-medium">Steps</h3>
          <ol className="space-y-2 text-xs">{p.steps.map((s) => (
            <li key={s.index} className="rounded border border-veil/10 p-2"><b>{s.src_name}</b> —<code> {s.edge_type} </code>→ <b>{s.dst_name}</b> <Badge tone={CLS_TONE[s.class === 'configured' || s.class === 'derived' ? 'VERIFIED_CONFIGURATION_PATH' : s.class === 'conditional' ? 'CONDITIONAL_PATH' : s.class === 'inferred' ? 'INFERRED_PATH' : 'THEORETICAL_PATH']}>{s.class}</Badge>
              <div className="mt-1 text-text-secondary">{s.mechanism}</div>
              {s.conditions.length > 0 && <div className="text-warning">unresolved: {s.conditions.join(', ')}</div>}
              {s.evidence && <div className="text-text-secondary">evidence: {s.evidence.source} · {s.evidence.locator} · collected {fmt(s.evidence.collected_at)} · {s.evidence.collector}</div>}</li>))}</ol>
          <h3 className="mb-1 mt-3 text-sm font-medium">Prerequisites</h3><ul className="list-disc pl-5 text-xs">{p.prerequisites.map((x) => <li key={x}>{x}</li>)}</ul>
          <h3 className="mb-1 mt-3 text-sm font-medium">Assumptions</h3><ul className="list-disc pl-5 text-xs text-text-secondary">{p.assumptions.map((x) => <li key={x}>{x}</li>)}</ul>
          {p.unresolved_conditions.length > 0 && <><h3 className="mb-1 mt-3 text-sm font-medium">Unresolved conditions</h3><ul className="list-disc pl-5 text-xs text-warning">{p.unresolved_conditions.map((x) => <li key={x}>{x}</li>)}</ul></>}
          <h3 className="mb-1 mt-3 text-sm font-medium">Recommended remediation</h3><ul className="list-disc pl-5 text-xs">{p.remediation.map((x) => <li key={x}>{x}</li>)}</ul>
          <AiExplain ws={ws} purpose="explain_attack_path" entityId={p.path_id} />
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- Privilege intelligence
function Privileges({ ws, go }: { ws: string; go: (t: Tab, key?: string) => void }) {
  const [sel, setSel] = useState<IdFinding | null>(null);
  const cols: Col<IdFinding>[] = [
    { header: 'Severity', cell: (f) => <Badge tone={SEV[f.severity]}>{f.severity}</Badge>, exportValue: (f) => f.severity },
    { header: 'Finding', cell: (f) => f.title, exportValue: (f) => f.title },
    { header: 'Rule', cell: (f) => <code className="text-xs">{f.rule_id}</code>, exportValue: (f) => f.rule_id },
    { header: 'Identity', cell: (f) => f.principal_name, exportValue: (f) => f.principal_name },
    { header: 'Status', cell: (f) => <StatusBadge value={f.status} />, exportValue: (f) => f.status },
    { header: 'Last seen', cell: (f) => <span className="text-xs">{fmt(f.last_seen)}</span>, exportValue: (f) => f.last_seen },
  ];
  const rules = ['privileged_identity', 'shadow_admin', 'public_trust', 'cross_account_trust', 'service_identity_privilege', 'stale_privilege', 'toxic_combination', 'broad_group_binding', 'default_serviceaccount_privileged', 'privileged_workload_privileged_sa', 'wildcard_rbac_rule', 'uid0_non_root', 'sudo_all_nopasswd', 'service_account_interactive_sudo', 'policy_write_exposure',
    // Active Directory, Entra, Azure and GCP rules (siorf/identity/providers.py)
    'kerberoastable_config', 'asrep_roastable_config', 'unconstrained_delegation', 'constrained_delegation_protocol_transition', 'privileged_password_never_expires', 'stale_admincount', 'cross_domain_trust_risk', 'dangerous_acl_on_privileged_object',
    'external_identity_privileged', 'stale_privileged_identity', 'risky_consent_grant', 'custom_role_wildcard', 'managed_identity_privileged', 'public_binding', 'basic_role_binding'];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">Each finding names the rule that produced it, the supporting permissions, why it matters, the evidence it came from and how to fix it. Findings appear after an analysis; a finding that is no longer detected is marked <i>not detected</i>, never deleted.</p></GlassCard>
      <PagedList<IdFinding> queryKey={['id', ws, 'findings']} exportName="identity-privilege-findings" onSelect={setSel} columns={cols} searchable={false} columnToggle emptyHint="No findings yet. Run an analysis from Attack Paths."
        fetcher={(p) => identityApi.findings(ws, { limit: p.limit, offset: p.offset, severity: p.extra?.severity || undefined, rule_id: p.extra?.rule_id || undefined, status: p.extra?.status || undefined })}
        filters={[{ key: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low'].map((x) => ({ value: x, label: x })) }, { key: 'rule_id', label: 'Rule', options: rules.map((x) => ({ value: x, label: x.replace(/_/g, ' ') })) }, { key: 'status', label: 'Status', options: ['open', 'not_detected'].map((x) => ({ value: x, label: x.replace('_', ' ') })) }]} />
      {sel && <PrivilegeFindingDrawer ws={ws} findingKey={sel.finding_key} title={sel.title} onClose={() => setSel(null)} onBlast={(k) => go('blast', k)} onIdentity={(k) => go('graph', k)} />}
    </>
  );
}
// ---------------------------------------------------------------- Blast radius
function Blast({ ws, focus, setFocus }: { ws: string; focus: string | null; setFocus: (k: string) => void }) {
  const toast = useToast();
  const { has } = usePermissions();
  const m = useMutation({ mutationFn: () => identityApi.blast(ws, focus as string), onError: (e: Error) => toast(e.message || 'Assessment failed', 'error') });
  const d: IdBlast | undefined = m.data;
  const levelTone: Record<string, string> = { direct: SEV.high, indirect: SEV.medium, conditional: SEV.low };
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">What this identity could reach if it were compromised, according to configuration. <b>Direct</b> = through its own and inherited group permissions; <b>indirect</b> = through role assumption / impersonation chains; <b>conditional</b> = through steps that depend on unevaluated conditions or escalation primitives. Reachability is not access that happened.</p>
        <PrincipalPicker ws={ws} value={focus} onPick={setFocus} />
        <button type="button" disabled={!focus || !has(P.analyze) || m.isPending} onClick={() => m.mutate()} className="mt-2 rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">{m.isPending ? 'Calculating…' : 'Assess blast radius'}</button>
        {!has(P.analyze) && <Need perm={P.analyze} />}
      </GlassCard>
      {d && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">{['direct', 'indirect', 'conditional'].map((l) => <GlassCard key={l}><div className="text-2xl font-heading">{d.counts[l] ?? 0}</div><div className="text-xs text-text-secondary">{l} identities</div></GlassCard>)}<GlassCard><div className="text-2xl font-heading">{d.unbounded_scopes}</div><div className="text-xs text-text-secondary">unbounded permission scopes</div></GlassCard></div>
          {d.privileged_reachable.length > 0 && <div role="alert" className="rounded border border-warning/35 bg-warning/10 p-2 text-xs text-warning">Reaches privileged identities: {d.privileged_reachable.map((p) => `${p.name} (${p.level})`).join(', ')}</div>}
          <GlassCard><h3 className="mb-2 text-sm font-medium">Reachable identities</h3>
            <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Identity</th><th>Type</th><th>Level</th><th>Hops</th><th>Via</th></tr></thead>
              <tbody>{d.reachable_identities.slice(0, 100).map((r) => <tr key={r.identity} className="border-t border-veil/10"><td className="py-1">{r.name}</td><td>{r.kind}</td><td><Badge tone={levelTone[r.level]}>{r.level}</Badge></td><td>{r.hops}</td><td className="text-text-secondary">{r.via.join(' → ')}</td></tr>)}</tbody></table>
            {d.reachable_identities.length === 0 && <Empty>No other identity is reachable from here.</Empty>}</GlassCard>
          <GlassCard><h3 className="mb-2 text-sm font-medium">Permission scopes granted</h3>
            <ul className="space-y-1 text-xs">{d.permission_scopes.slice(0, 60).map((s, i) => <li key={i}><Badge tone={levelTone[s.level]}>{s.level}</Badge> {(s.services ?? s.verbs ?? [s.effect]).join(', ')} on <code>{(s.resources ?? [s.scope ?? 'host']).join(', ')}</code>{s.unbounded && <span className="text-warning"> · unbounded</span>}<span className="text-text-secondary"> · {s.policy ?? ''}</span></li>)}</ul></GlassCard>
          {d.unknown.length > 0 && <GlassCard><h3 className="mb-1 text-sm font-medium">Unknown</h3><ul className="list-disc pl-5 text-xs text-warning">{d.unknown.map((u) => <li key={u}>{u}</li>)}</ul></GlassCard>}
          <p className="text-xs text-text-secondary">{d.coverage_note}</p>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- What-if simulator
const OPS: { op: IdChange['op']; label: string; fields: { k: string; label: string }[] }[] = [
  { op: 'remove_membership', label: 'Remove group membership', fields: [{ k: 'member', label: 'Member id' }, { k: 'group', label: 'Group id' }] },
  { op: 'detach_policy', label: 'Detach policy', fields: [{ k: 'principal', label: 'Principal id' }, { k: 'policy', label: 'Policy id' }] },
  { op: 'remove_trust', label: 'Remove trusted principal from a role', fields: [{ k: 'role', label: 'Role id' }, { k: 'principal', label: 'Trusted principal id' }] },
  { op: 'disable_principal', label: 'Disable identity', fields: [{ k: 'principal', label: 'Identity id' }] },
  { op: 'remove_edge', label: 'Remove relationship', fields: [{ k: 'type', label: 'Edge type' }, { k: 'src', label: 'Source id' }, { k: 'dst', label: 'Target id' }] },
];

function WhatIf({ ws }: { ws: string }) {
  const toast = useToast();
  const { has } = usePermissions();
  const [changes, setChanges] = useState<IdChange[]>([]);
  const [op, setOp] = useState<IdChange['op']>('remove_membership');
  const [vals, setVals] = useState<Record<string, string>>({});
  const [snap, setSnap] = useState('');
  const snaps = useQuery({ queryKey: ['id', ws, 'snaps'], queryFn: () => identityApi.snapshots(ws) });
  const [record, setRecord] = useState<string | null>(null);
  const sim = useMutation({ mutationFn: () => identityApi.simulate(ws, changes, snap || undefined), onError: (e: Error) => toast(e.message || 'Simulation failed', 'error') });
  const def = OPS.find((o) => o.op === op)!;
  const r = sim.data;
  const exportReport = () => {
    if (!r) return;
    const blob = new Blob([JSON.stringify({ changes, ...r }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `what-if-${r.sim_id}.json`; a.click(); URL.revokeObjectURL(a.href);
  };
  return (
    <div className="space-y-3">
      {record && <SimulationDrawer ws={ws} id={record} onClose={() => setRecord(null)} />}
      <SimulationLookup ws={ws} />
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">Applies proposed permission changes to an <b>in-memory copy</b> of a graph snapshot and recomputes the paths. Nothing in your directory, cloud accounts or clusters is changed or contacted. Use the ids shown in the Identity Explorer.</p>
        <label className="text-xs text-text-secondary">Snapshot
          <select value={snap} onChange={(e) => setSnap(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm"><option value="">current configuration</option>{(snaps.data?.items ?? []).map((s) => <option key={s.snapshot_id} value={s.snapshot_id}>{s.label || s.snapshot_id.slice(0, 8)} · {fmt(s.created_at)}</option>)}</select></label>
        <div className="mt-3 flex flex-wrap items-end gap-2 text-xs">
          <label className="text-text-secondary">Change<select value={op} onChange={(e) => { setOp(e.target.value as IdChange['op']); setVals({}); }} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">{OPS.map((o) => <option key={o.op} value={o.op}>{o.label}</option>)}</select></label>
          {def.fields.map((f) => <input key={f.k} aria-label={f.label} placeholder={f.label} value={vals[f.k] ?? ''} onChange={(e) => setVals({ ...vals, [f.k]: e.target.value })} className="w-64 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm" />)}
          <button type="button" disabled={def.fields.some((f) => !vals[f.k]?.trim())} onClick={() => { setChanges([...changes, { op, ...vals } as IdChange]); setVals({}); }} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">Add change</button>
        </div>
        <ul className="mt-2 space-y-1 text-xs">{changes.map((c, i) => <li key={i}><code>{c.op}</code> {Object.entries(c).filter(([k]) => k !== 'op').map(([k, v]) => `${k}=${short(String(v))}`).join(' ')} <button type="button" className="ml-2 text-accent hover:underline" onClick={() => setChanges(changes.filter((_, j) => j !== i))}>remove</button></li>)}</ul>
        <button type="button" disabled={changes.length === 0 || !has(P.analyze) || sim.isPending} onClick={() => sim.mutate()} className="mt-3 rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">{sim.isPending ? 'Simulating…' : 'Run simulation'}</button>
        {!has(P.analyze) && <Need perm={P.analyze} />}
      </GlassCard>
      {r && (
        <>
          <div role="status" className="rounded border border-success/30 bg-success/10 p-2 text-xs text-success">{r.note}</div>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4"><GlassCard><div className="text-2xl font-heading">{r.before_paths}</div><div className="text-xs text-text-secondary">paths before</div></GlassCard><GlassCard><div className="text-2xl font-heading">{r.after_paths}</div><div className="text-xs text-text-secondary">paths after</div></GlassCard><GlassCard><div className="text-2xl font-heading">{r.eliminated.length}</div><div className="text-xs text-text-secondary">eliminated</div></GlassCard><GlassCard><div className="text-2xl font-heading">{r.remaining.length}</div><div className="text-xs text-text-secondary">remaining</div></GlassCard></div>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Applied</h3><ul className="list-disc pl-5 text-xs">{r.applied.map((a) => <li key={a}>{a}</li>)}</ul></GlassCard>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Eliminated paths</h3><ul className="space-y-1 text-xs">{r.eliminated.slice(0, 50).map((p) => <li key={p.path_id}>{p.start_name} → {p.target_name} <ClsBadge c={p.classification} /></li>)}{r.eliminated.length === 0 && <li className="text-text-secondary">None: these changes do not cut any path.</li>}</ul></GlassCard>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Remaining paths</h3><ul className="space-y-1 text-xs">{r.remaining.slice(0, 50).map((p) => <li key={p.path_id}>{p.start_name} → {p.target_name} <ClsBadge c={p.classification} /></li>)}{r.remaining.length === 0 && <li className="text-text-secondary">None</li>}</ul></GlassCard>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Operational impact</h3><ul className="space-y-1 text-xs">{r.operational_impact.slice(0, 50).map((i) => <li key={i.principal}><b>{i.name}</b> loses {[...(i.lost_groups ?? []).map(short), ...i.lost_capabilities, ...(i.detached ?? []).map(short)].join(', ') || 'permissions'}<div className="text-text-secondary">{i.impact}</div></li>)}{r.operational_impact.length === 0 && <li className="text-text-secondary">No identity loses access.</li>}</ul></GlassCard>
          {r.warning && <p role="alert" className="text-xs text-warning">{r.warning}</p>}
          <div className="flex gap-3"><button type="button" onClick={() => setRecord(r.sim_id)} className="text-xs text-accent hover:underline">Open recorded simulation and comparison</button>
          <button type="button" onClick={exportReport} className="text-xs text-accent hover:underline">Export report (JSON)</button></div>
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- Permission evaluator
function Evaluator({ ws, focus, setFocus }: { ws: string; focus: string | null; setFocus: (k: string) => void }) {
  const toast = useToast();
  const { has } = usePermissions();
  const [action, setAction] = useState('s3:GetObject');
  const [resource, setResource] = useState('*');
  const [ctx, setCtx] = useState('{}');
  const m = useMutation({
    mutationFn: () => { let c: Record<string, any> = {}; try { c = JSON.parse(ctx || '{}'); } catch { throw new Error('Context must be valid JSON'); } return identityApi.evaluate(ws, focus as string, action, resource, c); },
    onError: (e: Error) => toast(e.message || 'Evaluation failed', 'error'),
  });
  const r: IdEvaluation | undefined = m.data;
  const [record, setRecord] = useState<string | null>(null);
  return (
    <div className="space-y-3">
      {record && <EvaluationDrawer ws={ws} id={record} onClose={() => setRecord(null)} />}
      <EvaluationLookup ws={ws} />
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">Provider-specific evaluation. AWS: explicit deny, permissions boundary, conditions (supply keys such as aws:SourceIp in Context to evaluate them). Active Directory: memberOf, AddMember, ForceChangePassword, WriteDacl, DCSync. Entra: role / graph-permission. Azure: action on a scope (put plane=data in the Context JSON for data-plane actions). GCP: permission on projects/ID. Kubernetes: additive RBAC (action = verb, resource = &quot;group/resource&quot;, context {'{'}namespace, name{'}'}). Linux: action &quot;sudo&quot;, resource = command, context {'{'}runas{'}'}. ALLOWED is only returned when no unevaluated condition or missing policy could change the answer.</p>
        <PrincipalPicker ws={ws} value={focus} onPick={setFocus} />
        <div className="mt-2 flex flex-wrap gap-2 text-sm">
          <input aria-label="Action" value={action} onChange={(e) => setAction(e.target.value)} placeholder="Action" className="w-56 rounded border border-veil/15 bg-transparent px-2 py-1" />
          <input aria-label="Resource" value={resource} onChange={(e) => setResource(e.target.value)} placeholder="Resource" className="w-72 rounded border border-veil/15 bg-transparent px-2 py-1" />
          <input aria-label="Context" value={ctx} onChange={(e) => setCtx(e.target.value)} placeholder='Context JSON, e.g. {"namespace":"app"}' className="w-72 rounded border border-veil/15 bg-transparent px-2 py-1" />
          <button type="button" disabled={!focus || !has(P.analyze) || m.isPending} onClick={() => m.mutate()} className="rounded border border-veil/20 px-3 py-1 disabled:opacity-40">Evaluate</button>
        </div>
        {!has(P.analyze) && <Need perm={P.analyze} />}
      </GlassCard>
      {r && (
        <GlassCard>
          <h3 className="text-sm font-medium">Result: <Badge tone={RES_TONE[r.result]}>{r.result}</Badge> <span className="text-xs text-text-secondary">confidence {r.confidence.toFixed(2)}</span>
            <button type="button" onClick={() => setRecord(r.evaluation_id)} className="ml-3 rounded border border-veil/20 px-2 py-0.5 text-xs font-normal">Open recorded evaluation</button></h3>
          <h4 className="mb-1 mt-3 text-xs font-medium">Trace</h4><ol className="list-decimal pl-5 text-xs">{r.trace.map((t, i) => <li key={i}>{t}</li>)}</ol>
          {r.conditions.length > 0 && <><h4 className="mb-1 mt-3 text-xs font-medium">Conditions that were not evaluated</h4><ul className="list-disc pl-5 text-xs text-warning">{r.conditions.map((c) => <li key={c}>{c}</li>)}</ul></>}
          {r.unresolved.length > 0 && <><h4 className="mb-1 mt-3 text-xs font-medium">Unresolved</h4><ul className="list-disc pl-5 text-xs text-warning">{r.unresolved.map((c) => <li key={c}>{c}</li>)}</ul></>}
          <h4 className="mb-1 mt-3 text-xs font-medium">Not visible to this evaluation</h4><ul className="list-disc pl-5 text-xs text-text-secondary">{r.unresolved_context.map((c) => <li key={c}>{c}</li>)}</ul>
          <h4 className="mb-1 mt-3 text-xs font-medium">Policies and evidence</h4><ul className="space-y-1 text-xs">{r.policy_refs.map((p) => <li key={p}>{p}</li>)}{r.evidence.map((e, i) => <li key={i} className="text-text-secondary">{e.source} · {e.locator}</li>)}</ul>
        </GlassCard>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- Unified attack graph
function layout(nodes: IdGraph['nodes'], edges: IdGraph['edges'], root: string) {
  const adj = new Map<string, string[]>();
  nodes.forEach((n) => adj.set(n.key, []));
  edges.forEach((e) => { adj.get(e.src)?.push(e.dst); adj.get(e.dst)?.push(e.src); });
  const depth = new Map<string, number>([[root, 0]]);
  const q = [root];
  while (q.length) { const c = q.shift() as string; for (const n of adj.get(c) ?? []) if (!depth.has(n)) { depth.set(n, (depth.get(c) as number) + 1); q.push(n); } }
  const rings = new Map<number, string[]>();
  nodes.forEach((n) => { const d = depth.get(n.key) ?? 1; rings.set(d, [...(rings.get(d) ?? []), n.key]); });
  const pos = new Map<string, { x: number; y: number }>();
  rings.forEach((list, d) => list.forEach((k, i) => { if (d === 0) pos.set(k, { x: 450, y: 260 }); else { const a = (2 * Math.PI * i) / list.length + d; pos.set(k, { x: 450 + Math.cos(a) * d * 160, y: 260 + Math.sin(a) * d * 105 }); } }));
  return pos;
}
const KIND_COLOR: Record<string, string> = { user: '#22d3ee', service_account: '#a78bfa', group: '#34d399', role: '#fbbf24', policy: '#94a3b8', account: '#f87171', host: '#60a5fa', k8s_resource: '#fb923c' };

function GraphScreen({ ws, focus, setFocus }: { ws: string; focus: string | null; setFocus: (k: string) => void }) {
  const [depth, setDepth] = useState(2);
  const [derived, setDerived] = useState(true);
  const [selEdge, setSelEdge] = useState<IdGraph['edges'][number] | null>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const [section, setSection] = useState<GraphView>('neighbourhood');
  const [snap, setSnap] = useState('');
  const snaps = useQuery({ queryKey: ['id', ws, 'snaps'], queryFn: () => identityApi.snapshots(ws) });
  const g = useQuery({ queryKey: ['id', ws, 'graph', focus, depth, derived, snap], queryFn: () => identityApi.graph(ws, focus as string, depth, derived, snap || undefined), enabled: !!focus && section === 'neighbourhood' });
  const pos = useMemo(() => (g.data && focus ? layout(g.data.nodes, g.data.edges, focus) : new Map<string, { x: number; y: number }>()), [g.data, focus]);
  return (
    <GraphData ws={ws} view={section} setView={setSection} onFocus={(k) => { setFocus(k); setSelEdge(null); }}>
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">Bounded neighbourhood of one identity (depth ≤ 3, ≤ 300 nodes, tenant-scoped). Solid cyan = stated by provider configuration; dashed amber = derived (assume-role, escalation primitive, impersonation). Click a line for its evidence. Scroll to zoom; the list below is the accessible equivalent.</p>
        <PrincipalPicker ws={ws} value={focus} onPick={(k) => { setFocus(k); setSelEdge(null); }} />
        <div className="mt-2 flex flex-wrap gap-3 text-xs"><label className="text-text-secondary">Depth<select value={depth} onChange={(e) => setDepth(Number(e.target.value))} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1"><option value={1}>1</option><option value={2}>2</option><option value={3}>3</option></select></label>
          <label className="flex items-center gap-1 text-text-secondary"><input type="checkbox" checked={derived} onChange={(e) => setDerived(e.target.checked)} />include derived edges</label>
          <label className="text-text-secondary">Snapshot<select value={snap} onChange={(e) => { setSnap(e.target.value); setSelEdge(null); }} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1"><option value="">current configuration</option>{(snaps.data?.items ?? []).map((s) => <option key={s.snapshot_id} value={s.snapshot_id}>{s.label || s.snapshot_id.slice(0, 8)} - {fmt(s.created_at)}</option>)}</select></label>
          <button type="button" className="text-accent hover:underline" onClick={() => setView({ k: 1, x: 0, y: 0 })}>Reset view</button></div>
      </GlassCard>
      {!focus ? <GlassCard><Empty>Pick an identity to draw its neighbourhood.</Empty></GlassCard> : g.isLoading ? <LoadingSpinner /> : g.error ? <ErrorBox error={g.error} onRetry={() => g.refetch()} /> : g.data && (
        <>
          {g.data.truncated && <div role="alert" className="rounded border border-warning/35 bg-warning/10 p-2 text-xs text-warning">Truncated at {g.data.limits.max_nodes} nodes. Lower the depth.</div>}
          <GlassCard>
            <svg role="img" aria-label={`Identity graph, ${g.data.nodes.length} nodes, ${g.data.edges.length} edges`} viewBox="0 0 900 520" className="h-[480px] w-full rounded bg-veil/5" onWheel={(e) => setView((v) => ({ ...v, k: Math.min(3, Math.max(0.4, v.k * (e.deltaY < 0 ? 1.1 : 0.9))) }))}>
              <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
                {g.data.edges.map((e, i) => { const a = pos.get(e.src), b = pos.get(e.dst); if (!a || !b) return null; const derivedEdge = e.method === 'derived-rule' || e.method === 'escalation-primitive'; return (
                  <g key={i} onClick={() => setSelEdge(e)} className="cursor-pointer"><line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={derivedEdge || e.conditions.length ? '#fbbf24' : EDGE_COLOR[e.status] ?? '#94a3b8'} strokeWidth={2} strokeDasharray={derivedEdge ? '6 4' : undefined} /><line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="transparent" strokeWidth={12} /><text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 3} fontSize={9} textAnchor="middle" fill="currentColor" opacity={0.7}>{e.type}</text></g>); })}
                {g.data.nodes.map((n) => { const p = pos.get(n.key); if (!p) return null; return (
                  <g key={n.key} transform={`translate(${p.x} ${p.y})`} className="cursor-pointer" tabIndex={0} aria-label={`${n.kind} ${n.name}`} onClick={() => { setFocus(n.key); setSelEdge(null); }} onKeyDown={(ev) => { if (ev.key === 'Enter') setFocus(n.key); }}>
                    <circle r={n.key === focus ? 14 : 9} fill={KIND_COLOR[n.kind] ?? '#64748b'} stroke="#0f172a" strokeWidth={2} /><text y={n.key === focus ? 28 : 22} fontSize={10} textAnchor="middle" fill="currentColor">{n.name.length > 26 ? `${n.name.slice(0, 25)}…` : n.name}</text></g>); })}
              </g>
            </svg>
          </GlassCard>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Edge evidence</h3>
            {!selEdge ? <Empty>Click a line in the graph.</Empty> : <div className="text-xs"><p><code>{selEdge.type}</code> {short(selEdge.src)} → {short(selEdge.dst)} · <StatusBadge value={selEdge.status} /> · method {selEdge.method}</p>{selEdge.mechanism && <p className="text-text-secondary">{selEdge.mechanism}</p>}{selEdge.conditions.length > 0 && <p className="text-warning">unresolved: {selEdge.conditions.join(', ')}</p>}<p className="text-text-secondary">{selEdge.evidence ? `${selEdge.evidence.source} · ${selEdge.evidence.locator} · collected ${fmt(selEdge.evidence.collected_at)}` : 'no direct source evidence (derived from other configured facts)'}</p></div>}</GlassCard>
          <GlassCard><h3 className="mb-1 text-sm font-medium">Accessible list ({g.data.nodes.length} nodes · {g.data.edges.length} edges)</h3><ul className="grid gap-1 text-xs md:grid-cols-2">{g.data.edges.slice(0, 80).map((e, i) => <li key={i}>{short(e.src)} <code>{e.type}</code> {short(e.dst)} <StatusBadge value={e.status} /></li>)}</ul></GlassCard>
        </>
      )}
    </div>
    </GraphData>
  );
}

// ---------------------------------------------------------------- Connectors & jobs
function Connectors({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const conns = useQuery({ queryKey: ['id', ws, 'connectors'], queryFn: () => identityApi.connectors(ws) });
  const provs = useQuery({ queryKey: ['id', ws, 'providers'], queryFn: () => identityApi.providers(ws) });
  const [prov, setProv] = useState<string | null>(null);
  const [form, setForm] = useState({ provider: 'aws', name: '', cluster: '', mode: 'import' as 'import' | 'live', server: '', base_dn: '', bind_dn: '', use_ssl: true, credential_ref: '', liveConfig: '' });
  const [sel, setSel] = useState<IdConnector | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);
  const [text, setText] = useState('');
  const jobs = useQuery({ queryKey: ['id', ws, 'jobs', sel?.connector_id], queryFn: () => identityApi.jobs(ws, (sel as IdConnector).connector_id), enabled: !!sel });
  const refresh = () => qc.invalidateQueries({ queryKey: ['id', ws] });
  const LIVE_PROVIDERS = new Set(['aws', 'kubernetes', 'active_directory', 'entra', 'azure', 'gcp']);
  const liveConfigFor = (): Record<string, any> => {
    if (form.provider === 'active_directory') return { server: form.server, base_dn: form.base_dn, bind_dn: form.bind_dn, use_ssl: form.use_ssl };
    if (form.liveConfig.trim()) { try { return JSON.parse(form.liveConfig); } catch { throw new Error('Live config must be valid JSON'); } }
    return {};
  };
  const create = useMutation({
    mutationFn: () => identityApi.createConnector(ws, {
      provider: form.provider, name: form.name, mode: form.mode,
      config: form.mode === 'live' ? liveConfigFor() : (form.provider === 'kubernetes' && form.cluster ? { cluster: form.cluster } : {}),
      credential_ref: form.mode === 'live' ? form.credential_ref.trim() || undefined : undefined,
    }),
    onSuccess: () => { refresh(); setForm({ ...form, name: '' }); toast('Connector created', 'success'); }, onError: (e: Error) => toast(e.message || 'Could not create connector', 'error'),
  });
  const validate = useMutation({ mutationFn: (id: string) => identityApi.validate(ws, id), onSuccess: (r) => { refresh(); toast(r.ok ? `Validated. Least privilege needed: ${r.least_privilege ?? 'n/a'}` : 'Validation failed', r.ok ? 'success' : 'error'); } });
  const collect = useMutation({
    mutationFn: () => {
      if (sel?.mode === 'live') return identityApi.collect(ws, (sel as IdConnector).connector_id, null);
      let payload: unknown;
      if (sel?.provider === 'linux' && !text.trim().startsWith('{')) throw new Error('Linux input must be JSON: {host, passwd, group, sudoers[]}');
      try { payload = JSON.parse(text); } catch { throw new Error('The document is not valid JSON'); }
      return identityApi.collect(ws, (sel as IdConnector).connector_id, payload);
    },
    onSuccess: (j) => { refresh(); toast(j.status === 'completed' ? `Collected ${j.counts.nodes} nodes, ${j.counts.edges} edges` : `Collection failed: ${j.error}`, j.status === 'completed' ? 'success' : 'error'); },
    onError: (e: Error) => toast(e.message || 'Collection failed', 'error'),
  });
  const bgCollect = useMutation({
    mutationFn: () => {
      if (sel?.mode === 'live') return identityApi.submitTask(ws, { kind: 'collect', connector_id: (sel as IdConnector).connector_id });
      let payload: unknown; try { payload = JSON.parse(text); } catch { throw new Error('The document is not valid JSON'); } return identityApi.submitTask(ws, { kind: 'collect', connector_id: (sel as IdConnector).connector_id, payload });
    },
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['id', ws, 'tasks'] }); toast('Collection queued in the background', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not queue the collection', 'error'),
  });
  const hint: Record<string, string> = { aws: 'Paste the JSON of: aws iam get-account-authorization-details', kubernetes: 'Paste the JSON of: kubectl get serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings,pods,deployments -A -o json', linux: 'Paste JSON {"host":"…","passwd":"<text of /etc/passwd>","group":"<text of /etc/group>","sudoers":["<text of /etc/sudoers>"]}', active_directory: 'Paste JSON {"domain":"corp.local","domain_sid":"S-1-5-21-…","entries":[ …LDAP objects with objectSid, member/memberOf, userAccountControl, servicePrincipalName, nTSecurityDescriptor (SDDL)… ]}', entra: 'Paste JSON of Microsoft Graph lists: {"users","groups","servicePrincipals","applications","directoryRoles","appRoleAssignments","oauth2PermissionGrants"}', azure: 'Paste JSON {"scopes","roleDefinitions","roleAssignments","denyAssignments","principals","groupMembers","managedIdentities"} (az role definition/assignment list output)', gcp: 'Paste JSON {"resources","iam_policies","roles","service_accounts"} (gcloud get-iam-policy / roles describe output)' };
  return (
    <div className="space-y-3">
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Providers</h3>
        <ul className="grid gap-1 text-xs md:grid-cols-2">{(provs.data?.items ?? []).map((p) => <li key={p.provider}><button type="button" className="mr-1 font-bold underline decoration-dotted" onClick={() => setProv(p.provider)} aria-label={`Health of ${p.provider}`}>{p.provider}</button> — {p.scope}</li>)}{(provs.data?.not_implemented ?? []).map((p) => <li key={p} className="text-text-secondary"><b>{p}</b> — not implemented</li>)}</ul>
        <p className="mt-2 text-[11px] text-text-secondary">Collectors are read-only. Import mode reads a document you submit (no credentials leave your hands). Live AWS/Kubernetes collection exists in code but has not been exercised against real accounts in automated tests.</p>
      </GlassCard>
      <GlassCard>
        {prov && <ProviderDrawer ws={ws} provider={prov} onClose={() => setProv(null)} />}
        <h3 className="mb-2 text-sm font-medium">New connector</h3>
        <div className="flex flex-wrap gap-2 text-sm">
          <select aria-label="Provider" value={form.provider} onChange={(e) => setForm({ ...form, provider: e.target.value, mode: LIVE_PROVIDERS.has(e.target.value) ? form.mode : 'import' })} className="rounded border border-veil/15 bg-transparent px-2 py-1"><option value="aws">AWS IAM</option><option value="kubernetes">Kubernetes RBAC</option><option value="linux">Linux</option><option value="active_directory">Active Directory</option><option value="entra">Entra ID</option><option value="azure">Azure RBAC</option><option value="gcp">GCP IAM</option></select>
          <input aria-label="Connector name" placeholder="Name (e.g. prod-aws)" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="w-56 rounded border border-veil/15 bg-transparent px-2 py-1" />
          {form.provider === 'kubernetes' && form.mode === 'import' && <input aria-label="Cluster name" placeholder="Cluster name" value={form.cluster} onChange={(e) => setForm({ ...form, cluster: e.target.value })} className="w-44 rounded border border-veil/15 bg-transparent px-2 py-1" />}
          {LIVE_PROVIDERS.has(form.provider) && (
            <select aria-label="Collection mode" value={form.mode} onChange={(e) => setForm({ ...form, mode: e.target.value as 'import' | 'live' })} className="rounded border border-veil/15 bg-transparent px-2 py-1">
              <option value="import">Import (paste/upload a document)</option>
              <option value="live">Live (the platform connects and reads directly)</option>
            </select>
          )}
          <button type="button" disabled={!form.name.trim() || !has(P.collect) || create.isPending} onClick={() => create.mutate()} className="rounded border border-veil/20 px-3 py-1 disabled:opacity-40">Create ({form.mode} mode)</button>
        </div>
        {form.mode === 'live' && form.provider === 'active_directory' && (
          <div className="mt-2 flex flex-wrap gap-2 text-sm">
            <input aria-label="LDAP server" placeholder="server (host:port, e.g. dc01.corp.local:636)" value={form.server} onChange={(e) => setForm({ ...form, server: e.target.value })} className="w-56 rounded border border-veil/15 bg-transparent px-2 py-1" />
            <input aria-label="Base DN" placeholder="base_dn (e.g. DC=corp,DC=local)" value={form.base_dn} onChange={(e) => setForm({ ...form, base_dn: e.target.value })} className="w-56 rounded border border-veil/15 bg-transparent px-2 py-1" />
            <input aria-label="Bind DN" placeholder="bind_dn (e.g. svc-readonly@corp.local)" value={form.bind_dn} onChange={(e) => setForm({ ...form, bind_dn: e.target.value })} className="w-56 rounded border border-veil/15 bg-transparent px-2 py-1" />
            <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={form.use_ssl} onChange={(e) => setForm({ ...form, use_ssl: e.target.checked })} /> use SSL</label>
            <input aria-label="Credential reference" placeholder="credential_ref (env var NAME on the server, never the password)" value={form.credential_ref} onChange={(e) => setForm({ ...form, credential_ref: e.target.value })} className="w-72 rounded border border-veil/15 bg-transparent px-2 py-1" />
          </div>
        )}
        {form.mode === 'live' && LIVE_PROVIDERS.has(form.provider) && form.provider !== 'active_directory' && (
          <div className="mt-2 flex flex-wrap gap-2 text-sm">
            <input aria-label="Live config JSON" placeholder='config (JSON, e.g. {"profile":"prod"} for AWS)' value={form.liveConfig} onChange={(e) => setForm({ ...form, liveConfig: e.target.value })} className="w-80 rounded border border-veil/15 bg-transparent px-2 py-1" />
            <input aria-label="Credential reference" placeholder="credential_ref (env var NAME on the server)" value={form.credential_ref} onChange={(e) => setForm({ ...form, credential_ref: e.target.value })} className="w-72 rounded border border-veil/15 bg-transparent px-2 py-1" />
          </div>
        )}
        {!has(P.collect) && <Need perm={P.collect} />}
        <p className="mt-1 text-[11px] text-text-secondary">Never enter secrets here: connectors store no credentials, and keys that look like secrets are rejected. For live mode, credential_ref is the NAME of an environment variable already set on the server (the bind password/token itself is never sent through this form).</p>
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Connectors</h3>
        {conns.isLoading ? <LoadingSpinner size="sm" /> : !conns.data?.items.length ? <Empty>No connectors yet.</Empty> : (
          <ul className="space-y-2">{conns.data.items.map((c) => (
            <li key={c.connector_id} className={`rounded border p-2 text-sm ${sel?.connector_id === c.connector_id ? 'border-accent/50' : 'border-veil/10'}`}>
              <div className="flex flex-wrap items-center justify-between gap-2"><span><b>{c.name}</b> <span className="text-xs text-text-secondary">{c.provider} · {c.mode}</span> <StatusBadge value={c.status} /></span>
                <span className="flex gap-3 text-xs"><button type="button" className="text-accent hover:underline" onClick={() => setSel(c)}>Open</button><button type="button" disabled={!has(P.collect) || validate.isPending} className="text-accent hover:underline disabled:opacity-40" onClick={() => validate.mutate(c.connector_id)}>Validate</button></span></div>
              <div className="text-xs text-text-secondary">last success {fmt(c.last_success)}{c.last_error ? ` · last error: ${c.last_error}` : ''}</div>
            </li>))}</ul>
        )}
      </GlassCard>
      <TasksPanel ws={ws} />
      {sel && (
        <GlassCard>
          <h3 className="mb-2 text-sm font-medium">Collect into {sel.name}</h3>
          {sel.mode === 'live' ? (
            <p className="mb-1 text-xs text-text-secondary">Live connector: the platform connects directly using the stored config and credential_ref ({sel.credential_ref ?? 'none set'}). No document to paste.</p>
          ) : (
            <>
              <p className="mb-1 text-xs text-text-secondary">{hint[sel.provider]}</p>
              <textarea aria-label="Provider document" value={text} onChange={(e) => setText(e.target.value)} rows={8} className="w-full rounded border border-veil/15 bg-transparent p-2 font-mono text-xs" placeholder="{ … }" />
              <input type="file" accept="application/json,.json" aria-label="Load document from file" className="mt-1 text-xs" onChange={async (e) => { const f = e.target.files?.[0]; if (f) setText(await f.text()); }} />
            </>
          )}
          <div className="mt-2 flex gap-2"><button type="button" disabled={(sel.mode === 'import' && !text.trim()) || !has(P.collect) || bgCollect.isPending} onClick={() => bgCollect.mutate()} className="rounded border border-veil/20 px-3 py-1.5 text-sm disabled:opacity-40">Collect in the background</button><button type="button" disabled={(sel.mode === 'import' && !text.trim()) || !has(P.collect) || collect.isPending} onClick={() => collect.mutate()} className="rounded border border-accent/40 px-3 py-1.5 text-sm text-accent disabled:opacity-40">{collect.isPending ? 'Collecting…' : 'Collect'}</button></div>
          {jobId && <IdentityJobDrawer ws={ws} id={jobId} onClose={() => setJobId(null)} />}
          <h4 className="mb-1 mt-4 text-sm font-medium">Collection jobs</h4>
          {jobs.isLoading ? <LoadingSpinner size="sm" /> : <ul className="space-y-2 text-xs">{(jobs.data?.items ?? []).map((j) => (
            <li key={j.job_id} className="rounded border border-veil/10 p-2"><button type="button" className="float-right text-accent underline" onClick={() => setJobId(j.job_id)}>Job status</button><StatusBadge value={j.status} /> {fmt(j.started_at)}{j.counts.nodes != null && ` · ${j.counts.nodes} nodes · ${j.counts.edges} edges · ${j.counts.policies} policies`}
              {j.error && <div className="text-error">{j.error}</div>}{j.warnings.slice(0, 5).map((w) => <div key={w} className="text-warning">warning: {w}</div>)}{j.caveats.length > 0 && <details className="mt-1 text-text-secondary"><summary>What this collection could not see</summary><ul className="list-disc pl-5">{j.caveats.map((c) => <li key={c}>{c}</li>)}</ul></details>}</li>))}{(jobs.data?.items ?? []).length === 0 && <li className="text-text-secondary">No jobs yet.</li>}</ul>}
        </GlassCard>
      )}
    </div>
  );
}
