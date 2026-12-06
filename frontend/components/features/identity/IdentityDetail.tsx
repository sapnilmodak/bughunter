'use client';

/** Detail workflows: principal permissions / relationships, graph inventory and snapshots, privilege finding, AI explanation, recorded simulations, tasks and collection jobs. */
import { ReactNode, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { TabRail } from '@/components/console';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Badge, Col, Drawer, Empty, ErrorBox, KV, PagedList, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { IdGraphEdge, IdGraphNode, IdPath, IDENTITY_PERMISSIONS as P, identityApi } from '@/lib/api/identity';
import { intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const short = (k: string) => k.split(':').slice(-1)[0].split('/').slice(-1)[0];
const msg = (e: unknown) => (e as Error)?.message || 'request failed';
const LINK = 'text-accent underline disabled:opacity-40';
const BTN = 'rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40';
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1 text-sm';
const PROVIDERS = ['aws', 'kubernetes', 'linux', 'active_directory', 'entra', 'azure', 'gcp'];
const NODE_KINDS = ['user', 'service_account', 'group', 'role', 'policy', 'account', 'resource', 'k8s_resource', 'host', 'scope'];
const opts = (list: string[]) => list.map((value) => ({ value, label: value.replace(/_/g, ' ') }));
const H = ({ children }: { children: ReactNode }) => <h3 className="mb-1 mt-4 text-sm font-medium">{children}</h3>;

type Q = { isLoading: boolean; error: unknown; refetch: () => void };
function State({ q, children }: { q: Q; children: ReactNode }) {
  if (q.isLoading) return <LoadingSpinner size="sm" />;
  if (q.error) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  return <>{children}</>;
}

// ---------------------------------------------------------------- principal
/** GET /principals/permissions */
export function PrincipalPermissions({ ws, id }: { ws: string; id: string }) {
  const q = useQuery({ queryKey: ['id', ws, 'principal-permissions', id], queryFn: () => identityApi.principalPermissions(ws, id) });
  const x = q.data;
  return (
    <State q={q}>
      {x && (
        <>
          <H>Privileges held directly</H>
          {x.capabilities_held_directly.length ? <ul className="space-y-1 text-xs">{x.capabilities_held_directly.map((c) => <li key={c.capability}><Badge tone={SEV[c.severity]}>{c.severity}</Badge> {c.capability} <span className="text-text-secondary">{c.detail}</span></li>)}</ul> : <Empty>None of the modelled privileged capabilities.</Empty>}
          <H>Groups (inherited access)</H>
          {x.groups.length ? <ul className="text-xs">{x.groups.map((g) => <li key={g.key}>{g.name} <code className="break-all text-text-secondary">{g.key}</code></li>)}</ul> : <Empty>No group membership.</Empty>}
          <H>Policies and permissions ({x.policies.length})</H>
          {x.policies.length === 0 && <Empty>No policy is attached in the collected data.</Empty>}
          <ul className="space-y-2 text-xs">{x.policies.map((pol, i) => (
            <li key={i} className="rounded border border-veil/10 p-2"><b>{pol.name ?? pol.policy}</b> <span className="text-text-secondary">{pol.role} · {pol.kind ?? 'document missing'}{pol.inherited ? ` · inherited via ${pol.via}` : ''}{pol.scope ? ` · scope ${pol.scope}` : ''}</span>
              <div className="break-all text-text-secondary">{pol.policy}</div>
              {!pol.document_available && <div className="text-warning">Policy document was not collected: effective permissions are UNKNOWN.</div>}
              {pol.statements.length > 0 && <details className="mt-1"><summary className="cursor-pointer">{pol.statements.length} statement(s)</summary>{pol.statements.map((s, j) => <pre key={j} className="mt-1 max-h-40 overflow-auto rounded bg-veil/5 p-1 text-[10px]">{JSON.stringify(s, null, 1)}</pre>)}</details>}
              {pol.evidence && <div className="text-text-secondary">evidence: {pol.evidence.source} · {pol.evidence.locator}</div>}
            </li>))}</ul>
          {x.caveats.length > 0 && <><H>What was not collected</H><ul className="list-disc pl-5 text-xs text-text-secondary">{x.caveats.map((c) => <li key={c}>{c}</li>)}</ul></>}
        </>
      )}
    </State>
  );
}

/** GET /principals/relationships */
export function PrincipalRelationships({ ws, id }: { ws: string; id: string }) {
  const [direction, setDirection] = useState('');
  const [type, setType] = useState('');
  const q = useQuery({ queryKey: ['id', ws, 'principal-relationships', id], queryFn: () => identityApi.principalRelationships(ws, id) });
  const all = q.data?.relationships ?? [];
  const types = Array.from(new Set(all.map((r) => r.type))).sort();
  const rows = all.filter((r) => (!direction || r.direction === direction) && (!type || r.type === type));
  return (
    <State q={q}>
      <div className="mb-2 flex flex-wrap gap-3 text-xs text-text-secondary">
        <label>Direction<select value={direction} onChange={(e) => setDirection(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">both</option><option value="out">outgoing</option><option value="in">incoming</option></select></label>
        <label>Type<select value={type} onChange={(e) => setType(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">all</option>{types.map((t) => <option key={t} value={t}>{t}</option>)}</select></label>
      </div>
      {all.length >= 300 && <p className="mb-2 text-xs text-warning">The server returns at most 300 relationships; there may be more (see Graph data).</p>}
      {rows.length === 0 ? <Empty>No relationship matches.</Empty> : (
        <ul className="space-y-1 text-xs">{rows.map((e, i) => (
          <li key={i} className="rounded border border-veil/10 p-2"><code>{e.type}</code> {e.direction === 'out' ? '→' : '←'} <span title={e.other}>{e.other_name ?? short(e.other)}</span> <StatusBadge value={e.status} />
            {e.conditions.length > 0 && <div className="text-warning">conditional: {e.conditions.join(', ')}</div>}
            {e.evidence && <div className="text-text-secondary">evidence: {e.evidence.source} · {e.evidence.locator} · collected {fmt(e.evidence.collected_at)}</div>}</li>))}</ul>
      )}
    </State>
  );
}

// ---------------------------------------------------------------- graph inventory and snapshots
function GraphNodes({ ws, onFocus, onEdges }: { ws: string; onFocus: (k: string) => void; onEdges: (k: string) => void }) {
  const cols: Col<IdGraphNode>[] = [
    { header: 'Name', cell: (n) => <span className="break-all" title={n.node_key}>{n.name}</span>, exportValue: (n) => n.name },
    { header: 'Key', cell: (n) => <code className="break-all text-[11px]">{n.node_key}</code>, exportValue: (n) => n.node_key },
    { header: 'Provider', cell: (n) => n.provider, exportValue: (n) => n.provider },
    { header: 'Kind', cell: (n) => n.kind.replace(/_/g, ' '), exportValue: (n) => n.kind },
    { header: 'Collected', cell: (n) => <span className="text-xs">{fmt(n.collected_at)}</span>, exportValue: (n) => n.collected_at },
    { header: '', cell: (n) => <span className="flex gap-2 text-xs"><button type="button" className={LINK} onClick={() => onFocus(n.node_key)}>Neighbourhood</button><button type="button" className={LINK} onClick={() => onEdges(n.node_key)}>Edges</button></span> },
  ];
  return <PagedList<IdGraphNode> queryKey={['id', ws, 'graph-nodes']} exportName="identity-graph-nodes" columns={cols} columnToggle emptyHint="No node collected yet."
    fetcher={(p) => identityApi.graphNodes(ws, { q: p.q?.slice(0, 200), limit: p.limit, offset: p.offset, provider: p.extra?.provider || undefined, kind: p.extra?.kind || undefined })}
    filters={[{ key: 'provider', label: 'Provider', options: opts(PROVIDERS) }, { key: 'kind', label: 'Kind', options: opts(NODE_KINDS) }]} />;
}

type EdgeFilter = { edge_type: string; src: string; dst: string };

function GraphEdges({ ws, initial }: { ws: string; initial: EdgeFilter }) {
  const [form, setForm] = useState(initial);
  const [f, setF] = useState(initial);
  const [sel, setSel] = useState<IdGraphEdge | null>(null);
  const cols: Col<IdGraphEdge>[] = [
    { header: 'Source', cell: (e) => <span className="break-all" title={e.src}>{short(e.src)}</span>, exportValue: (e) => e.src },
    { header: 'Type', cell: (e) => <code className="text-xs">{e.edge_type}</code>, exportValue: (e) => e.edge_type },
    { header: 'Target', cell: (e) => <span className="break-all" title={e.dst}>{short(e.dst)}</span>, exportValue: (e) => e.dst },
    { header: 'Status', cell: (e) => <StatusBadge value={e.status} />, exportValue: (e) => e.status },
    { header: 'Method', cell: (e) => <span className="text-xs">{e.method}</span>, exportValue: (e) => e.method },
    { header: 'Conditions', cell: (e) => (e.conditions.length ? <span className="text-xs text-warning">{e.conditions.join(', ')}</span> : '-'), exportValue: (e) => e.conditions.join('; ') },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <form className="flex flex-wrap items-center gap-2" onSubmit={(e) => { e.preventDefault(); setF({ edge_type: form.edge_type.trim(), src: form.src.trim(), dst: form.dst.trim() }); }}>
          {(['edge_type', 'src', 'dst'] as const).map((k) => <input key={k} aria-label={k === 'edge_type' ? 'Edge type' : k === 'src' ? 'Source id' : 'Target id'} placeholder={k === 'edge_type' ? 'Edge type (exact)' : k === 'src' ? 'Source id (exact)' : 'Target id (exact)'} value={form[k]} onChange={(e) => setForm({ ...form, [k]: e.target.value })} className={`w-64 ${FIELD}`} />)}
          <button type="submit" className={BTN}>Filter edges</button>
        </form>
      </GlassCard>
      <PagedList<IdGraphEdge> key={`${f.edge_type}|${f.src}|${f.dst}`} queryKey={['id', ws, 'graph-edges', f.edge_type, f.src, f.dst]} exportName="identity-graph-edges" columns={cols} onSelect={setSel} searchable={false} columnToggle emptyHint="No edge matches."
        fetcher={(p) => identityApi.graphEdges(ws, { limit: p.limit, offset: p.offset, edge_type: f.edge_type || undefined, src: f.src || undefined, dst: f.dst || undefined, conditional: p.extra?.conditional ? p.extra.conditional === 'yes' : undefined })}
        filters={[{ key: 'conditional', label: 'Conditional', options: [{ value: 'yes', label: 'yes' }, { value: 'no', label: 'no' }] }]} />
      {sel && (
        <Drawer title={sel.edge_type} onClose={() => setSel(null)}>
          <dl><KV label="Source"><code className="break-all text-xs">{sel.src}</code></KV><KV label="Target"><code className="break-all text-xs">{sel.dst}</code></KV><KV label="Provider / scope">{sel.provider} / {sel.scope || '-'}</KV><KV label="Status"><StatusBadge value={sel.status} /></KV><KV label="Method">{sel.method}</KV><KV label="Conditions">{sel.conditions.join(', ') || 'none'}</KV><KV label="Collected">{fmt(sel.collected_at)}</KV></dl>
          <H>Evidence</H>{sel.evidence ? <p className="break-all text-xs">{sel.evidence.source} · {sel.evidence.locator} · collected {fmt(sel.evidence.collected_at)} by {sel.evidence.collector}</p> : <Empty>No direct source evidence.</Empty>}
          <H>Detail</H><pre className="max-h-48 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(sel.detail, null, 2)}</pre>
        </Drawer>
      )}
    </div>
  );
}

function Snapshots({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [label, setLabel] = useState('');
  const q = useQuery({ queryKey: ['id', ws, 'snaps'], queryFn: () => identityApi.snapshots(ws) });
  const create = useMutation({
    mutationFn: () => identityApi.createSnapshot(ws, label.trim() || undefined),
    onSuccess: (s) => { setLabel(''); qc.invalidateQueries({ queryKey: ['id', ws] }); toast(s.reused ? `Configuration is unchanged: snapshot ${s.snapshot_id.slice(0, 8)} already holds it (the new label was not applied)` : `Snapshot ${s.snapshot_id.slice(0, 8)} created`, 'success'); },
    onError: (e) => toast(msg(e), 'error'),
  });
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">A snapshot freezes the collected identity model under a content digest. Analyses, blast radius and simulations run against a snapshot. Unchanged data reuses the existing one.</p>
        <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (has(P.analyze)) create.mutate(); }}>
          <input aria-label="Snapshot label" placeholder="Label (optional)" maxLength={120} value={label} onChange={(e) => setLabel(e.target.value)} className={`w-64 ${FIELD}`} />
          <button type="submit" disabled={!has(P.analyze) || create.isPending} className={BTN}>{create.isPending ? 'Creating…' : 'Create snapshot'}</button>
        </form>
        {!has(P.analyze) && <p className="mt-1 text-xs text-text-secondary">Requires the {P.analyze} permission.</p>}
        {create.error && <p role="alert" className="mt-2 text-xs text-error">{msg(create.error)}</p>}
      </GlassCard>
      <GlassCard>
        <State q={q}>
          {!q.data?.items.length ? <Empty>No snapshot yet.</Empty> : (
            <div className="overflow-x-auto"><table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Created</th><th>Label</th><th>Snapshot id</th><th>Digest</th><th>Nodes</th><th>Edges</th><th>Policies</th></tr></thead>
              <tbody>{q.data.items.map((s) => <tr key={s.snapshot_id} className="border-t border-veil/10"><td className="py-1">{fmt(s.created_at)}</td><td>{s.label ?? '-'}</td><td><code className="break-all">{s.snapshot_id}</code></td><td><code title={s.digest}>{s.digest.slice(0, 12)}</code></td><td>{s.counts.nodes}</td><td>{s.counts.edges}</td><td>{s.counts.policies}</td></tr>)}</tbody></table></div>
          )}
        </State>
      </GlassCard>
    </div>
  );
}

export type GraphView = 'neighbourhood' | 'nodes' | 'edges' | 'snapshots';

/** Sub-navigation of the graph screen; `neighbourhood` is rendered by the caller. */
export function GraphData({ ws, view, setView, onFocus, children }: { ws: string; view: GraphView; setView: (v: GraphView) => void; onFocus: (k: string) => void; children: ReactNode }) {
  const [edgeSeed, setEdgeSeed] = useState<EdgeFilter>({ edge_type: '', src: '', dst: '' });
  return (
    <div className="space-y-3">
      <TabRail ariaLabel="Graph views" active={view} onChange={(v) => { setEdgeSeed({ edge_type: '', src: '', dst: '' }); setView(v as GraphView); }} tabs={[{ id: 'neighbourhood', label: 'Neighbourhood' }, { id: 'nodes', label: 'Nodes' }, { id: 'edges', label: 'Edges' }, { id: 'snapshots', label: 'Snapshots' }]} />
      {view === 'neighbourhood' && children}
      {view === 'nodes' && <GraphNodes ws={ws} onFocus={(k) => { onFocus(k); setView('neighbourhood'); }} onEdges={(k) => { setEdgeSeed({ edge_type: '', src: k, dst: '' }); setView('edges'); }} />}
      {view === 'edges' && <GraphEdges key={edgeSeed.src} ws={ws} initial={edgeSeed} />}
      {view === 'snapshots' && <Snapshots ws={ws} />}
    </div>
  );
}

// ---------------------------------------------------------------- AI explanation
/** POST /ai/explain. Clearly separated from stored facts; never saved. */
export function AiExplain({ ws, purpose, entityId }: { ws: string; purpose: 'explain_attack_path' | 'explain_privilege_finding'; entityId: string }) {
  const { has } = usePermissions();
  const status = useQuery({ queryKey: ['ic', ws, 'ai-status'], queryFn: () => intelligenceApi.aiStatus(ws), retry: false });
  const ask = useMutation({ mutationFn: () => identityApi.aiExplain(ws, purpose, entityId) });
  const s = status.data;
  const blocked = s ? !s.ready : false;
  return (
    <section aria-label="AI explanation" className="mt-4 rounded border border-dashed border-amber-400/40 p-3">
      <h3 className="text-sm font-medium">AI explanation <Badge tone="text-amber-300 border-amber-400/40">unverified · generated</Badge></h3>
      <p className="mt-1 text-xs text-text-secondary">Sends only this record&apos;s stored facts (secrets redacted) to the configured model. The text is not evidence, is never saved to any record, and may be wrong.</p>
      {s && !s.enabled && <p className="mt-2 text-xs text-text-secondary">AI assistance is disabled for this workspace. It is enabled under Intelligence Core settings.</p>}
      {s?.enabled && !s.ready && <p className="mt-2 text-xs text-amber-300">Model unavailable: {s.reason}</p>}
      {status.error ? <p className="mt-2 text-xs text-text-secondary">AI status could not be read ({msg(status.error)}); the request itself will be checked by the server.</p> : null}
      {!has(P.analyze) && <p className="mt-2 text-xs text-text-secondary">Requires the {P.analyze} permission.</p>}
      <button type="button" disabled={!has(P.analyze) || blocked || status.isLoading || ask.isPending} onClick={() => ask.mutate()} className="mt-2 rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">{ask.isPending ? 'Asking…' : purpose === 'explain_attack_path' ? 'Explain this path' : 'Explain this finding'}</button>
      {ask.error && <p role="alert" className="mt-2 text-xs text-error">{msg(ask.error)}</p>}
      {ask.data && (
        <div className="mt-3 rounded bg-veil/5 p-2 text-sm">
          <p className="whitespace-pre-line break-words">{ask.data.answer}</p>
          {ask.data.unverified_citations.length > 0 && <p role="alert" className="mt-2 text-xs text-amber-300">Cites ids that are not in this record&apos;s context: {ask.data.unverified_citations.join(', ')}. Treat the answer with suspicion.</p>}
          <p className="mt-2 text-[11px] text-text-secondary">{ask.data.provider}{ask.data.model ? ` / ${ask.data.model}` : ''} · based on {ask.data.context_ids.length} stored record id(s) · {ask.data.disclaimer}</p>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- privilege finding
/** GET /privileges/findings/{finding_key} */
export function PrivilegeFindingDrawer({ ws, findingKey, title, onClose, onBlast, onIdentity }: { ws: string; findingKey: string; title: string; onClose: () => void; onBlast: (principal: string) => void; onIdentity: (principal: string) => void }) {
  const q = useQuery({ queryKey: ['id', ws, 'finding', findingKey], queryFn: () => identityApi.finding(ws, findingKey) });
  const f = q.data;
  return (
    <Drawer title={f?.title ?? title} onClose={onClose}>
      <State q={q}>
        {f && (
          <>
            <dl><KV label="Severity"><Badge tone={SEV[f.severity]}>{f.severity}</Badge></KV><KV label="Status"><StatusBadge value={f.status} /></KV><KV label="Rule"><code>{f.rule_id}</code></KV><KV label="Identity">{f.principal_name}<code className="block break-all text-[11px] text-text-secondary">{f.principal}</code></KV><KV label="Resource"><code className="break-all text-xs">{f.resource || '-'}</code></KV><KV label="First / last seen">{fmt(f.first_seen)} / {fmt(f.last_seen)}</KV><KV label="Finding key"><code className="break-all text-xs">{f.finding_key}</code></KV></dl>
            <H>Why this matters</H><p className="text-sm">{f.explanation}</p>
            <H>Supporting permissions</H><ul className="list-disc pl-5 text-xs">{f.supporting.map((s) => <li key={s}>{s}</li>)}</ul>
            <H>Evidence</H><ul className="space-y-1 text-xs">{f.evidence.map((e, i) => <li key={i} className="break-all">{e.source} · {e.locator} · collected {fmt(e.collected_at)}</li>)}{f.evidence.length === 0 && <li className="text-text-secondary">none attached</li>}</ul>
            <H>Remediation</H><p className="text-sm">{f.remediation}</p>
            <div className="mt-3 flex gap-3 text-xs"><button type="button" className={LINK} onClick={() => onBlast(f.principal)}>Blast radius of this identity</button><button type="button" className={LINK} onClick={() => onIdentity(f.principal)}>Open in graph</button></div>
            <AiExplain ws={ws} purpose="explain_privilege_finding" entityId={f.finding_key} />
          </>
        )}
      </State>
    </Drawer>
  );
}

// ---------------------------------------------------------------- recorded simulation
const PathList = ({ items, empty }: { items: IdPath[]; empty: string }) => (items.length === 0 ? <Empty>{empty}</Empty> : <ul className="space-y-1 text-xs">{items.map((p) => <li key={p.path_id}>{p.start_name} → {p.target_name} <span className="text-text-secondary">{p.capability} · {p.hops} hop(s)</span> <Badge>{p.classification.replace(/_/g, ' ').toLowerCase()}</Badge></li>)}</ul>);

/** GET /simulations/{sim_id} (record) and GET /simulations/{sim_id}/comparison. */
export function SimulationDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const [tab, setTab] = useState('record');
  const rec = useQuery({ queryKey: ['id', ws, 'simulation', id], queryFn: () => identityApi.simulation(ws, id), retry: false });
  const cmp = useQuery({ queryKey: ['id', ws, 'comparison', id], queryFn: () => identityApi.comparison(ws, id), enabled: tab === 'comparison', retry: false });
  const r = rec.data;
  const c = cmp.data;
  const download = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }));
    const a = document.createElement('a'); a.href = url; a.download = `what-if-${id}.json`; a.click(); URL.revokeObjectURL(url);
  };
  return (
    <Drawer title="Recorded simulation" onClose={onClose}>
      <State q={rec}>
        {r && (
          <>
            <TabRail ariaLabel="Simulation views" active={tab} onChange={setTab} tabs={[{ id: 'record', label: 'Record' }, { id: 'comparison', label: 'Before / after' }]} />
            {r.comparison_incomplete && <p role="alert" className="mt-2 rounded border border-warning/35 bg-warning/10 p-2 text-xs text-warning">{r.warning ?? 'An analysis cap was exceeded; the comparison may be incomplete.'}</p>}
            {tab === 'record' && (
              <div className="mt-3">
                <dl><KV label="Simulation id"><code className="break-all text-xs">{r.sim_id}</code></KV><KV label="Snapshot"><code className="break-all text-xs">{r.snapshot_id ?? '-'}</code></KV><KV label="Run by">{r.created_by}</KV><KV label="Run at">{fmt(r.created_at)}</KV><KV label="Live systems modified">{r.live_systems_modified ? 'yes' : 'no'}</KV></dl>
                <p className="mt-2 text-xs text-text-secondary">{r.note}</p>
                <H>Requested changes</H><ul className="space-y-1 text-xs">{r.changes.map((ch, i) => <li key={i}><code>{ch.op}</code> <span className="break-all">{Object.entries(ch).filter(([k]) => k !== 'op').map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : String(v)}`).join(' ')}</span></li>)}</ul>
                <H>Applied</H><ul className="list-disc pl-5 text-xs">{r.applied.map((a, i) => <li key={i}>{a}</li>)}</ul>
                <button type="button" onClick={download} className={`mt-3 text-xs ${LINK}`}>Export record (JSON)</button>
              </div>
            )}
            {tab === 'comparison' && (
              <div className="mt-3">
                <State q={cmp}>
                  {c && (
                    <>
                      <dl><KV label="Paths before">{c.before_paths}</KV><KV label="Paths after">{c.after_paths}</KV></dl>
                      <H>Eliminated ({c.eliminated.length})</H><PathList items={c.eliminated} empty="These changes do not cut any path." />
                      <H>Remaining ({c.remaining.length})</H><PathList items={c.remaining} empty="None." />
                      <H>New ({c.new.length})</H><PathList items={c.new} empty="No new path appears." />
                      <H>Weakened ({c.weakened.length})</H>{c.weakened.length === 0 ? <Empty>None.</Empty> : <ul className="space-y-1 text-xs">{c.weakened.map((w) => <li key={w.after.path_id}>{w.after.start_name} → {w.after.target_name}: weakest step {w.before.weakest_edge} → {w.after.weakest_edge}</li>)}</ul>}
                      <H>Operational impact ({c.operational_impact.length})</H>
                      {c.operational_impact.length === 0 ? <Empty>No identity loses access.</Empty> : <ul className="space-y-1 text-xs">{c.operational_impact.map((i) => <li key={i.principal}><b>{i.name}</b> loses {[...(i.lost_groups ?? []).map(short), ...(i.lost_capabilities ?? []), ...(i.detached ?? []).map(short)].join(', ') || 'permissions'}<div className="text-text-secondary">{i.impact}</div></li>)}</ul>}
                    </>
                  )}
                </State>
              </div>
            )}
          </>
        )}
      </State>
    </Drawer>
  );
}

/** Open a stored simulation by id (there is no list endpoint). */
export function SimulationLookup({ ws }: { ws: string }) {
  const [id, setId] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const valid = /^[0-9a-fA-F-]{8,64}$/.test(id.trim());
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Open a recorded simulation</h3>
      <p className="mb-2 text-xs text-text-secondary">Paste a simulation id from a report, background task or audit entry. The API does not list simulations.</p>
      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (valid) setOpen(id.trim()); }}>
        <input aria-label="Simulation id" value={id} onChange={(e) => setId(e.target.value)} placeholder="Simulation id (UUID)" className={`w-full max-w-md font-mono ${FIELD}`} />
        <button type="submit" disabled={!valid} className={BTN}>Open</button>
      </form>
      {open && <SimulationDrawer ws={ws} id={open} onClose={() => setOpen(null)} />}
    </GlassCard>
  );
}

// ---------------------------------------------------------------- collection job and background task
/** GET /jobs/{job_id}: polls while the job is running. */
export function IdentityJobDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ['id', ws, 'job', id], queryFn: () => identityApi.job(ws, id), refetchInterval: (query: any) => (query?.state?.data?.status === 'running' ? 1500 : false) });
  const j = q.data;
  return (
    <Drawer title="Collection job" onClose={onClose}>
      <State q={q}>
        {j && (
          <>
            <dl><KV label="Job id"><code className="break-all text-xs">{j.job_id}</code></KV><KV label="Status"><StatusBadge value={j.status} /></KV><KV label="Connector"><code className="break-all text-xs">{j.connector_id}</code></KV><KV label="Started">{fmt(j.started_at)}</KV><KV label="Completed">{j.completed_at ? fmt(j.completed_at) : 'not finished'}</KV></dl>
            {j.error && <p role="alert" className="mt-2 break-words text-xs text-error">{j.error}</p>}
            <H>Counts</H>{Object.keys(j.counts).length === 0 ? <Empty>No counts recorded.</Empty> : <pre className="max-h-40 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(j.counts, null, 2)}</pre>}
            <H>Warnings ({j.warnings.length})</H>{j.warnings.length === 0 ? <Empty>None.</Empty> : <ul className="list-disc pl-5 text-xs text-warning">{j.warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>}
            <H>What this collection could not see</H>{j.caveats.length === 0 ? <Empty>Nothing recorded.</Empty> : <ul className="list-disc pl-5 text-xs text-text-secondary">{j.caveats.map((c, i) => <li key={i}>{c}</li>)}</ul>}
          </>
        )}
      </State>
    </Drawer>
  );
}

/** GET /tasks/{task_id}: polls while queued or running, links to what the task produced. */
export function IdentityTaskDrawer({ ws, id, onClose, onSimulation, onJob }: { ws: string; id: string; onClose: () => void; onSimulation: (simId: string) => void; onJob: (jobId: string) => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [confirm, setConfirm] = useState(false);
  const q = useQuery({ queryKey: ['id', ws, 'task', id], queryFn: () => identityApi.task(ws, id), refetchInterval: (query: any) => (['queued', 'running'].includes(query?.state?.data?.status) ? 1500 : false) });
  const cancel = useMutation({
    mutationFn: () => identityApi.cancelTask(ws, id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['id', ws] }); toast('Cancellation requested', 'success'); },
    onError: (e) => toast(msg(e), 'error'),
    onSettled: () => setConfirm(false),
  });
  const t = q.data;
  const active = t?.status === 'queued' || t?.status === 'running';
  const simId = typeof t?.result?.sim_id === 'string' ? t.result.sim_id : null;
  const jobId = typeof t?.result?.job_id === 'string' ? t.result.job_id : null;
  return (
    <Drawer title={t ? `Task: ${t.kind}` : 'Task'} onClose={onClose}>
      <State q={q}>
        {t && (
          <>
            <dl><KV label="Task id"><code className="break-all text-xs">{t.task_id}</code></KV><KV label="Status"><StatusBadge value={t.status} />{active && <span className="ml-2 text-xs text-text-secondary">refreshing…</span>}</KV><KV label="Stage">{t.progress.stage ?? '-'}</KV><KV label="Attempts">{t.attempts} of {t.max_attempts}</KV><KV label="Created">{fmt(t.created_at)}</KV><KV label="Started">{t.started_at ? fmt(t.started_at) : 'not started'}</KV><KV label="Completed">{t.completed_at ? fmt(t.completed_at) : 'not finished'}</KV></dl>
            {t.error && <p role="alert" className="mt-2 break-words text-xs text-error">{t.error}</p>}
            <H>Parameters</H><pre className="max-h-40 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(t.params, null, 2)}</pre>
            <H>Result</H>{t.result ? <pre className="max-h-64 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(t.result, null, 2)}</pre> : <Empty>{active ? 'Not available until the task finishes.' : 'No result was stored.'}</Empty>}
            <div className="mt-3 flex flex-wrap gap-3 text-xs">
              {simId && <button type="button" className={LINK} onClick={() => onSimulation(simId)}>Open the simulation</button>}
              {jobId && <button type="button" className={LINK} onClick={() => onJob(jobId)}>Open the collection job</button>}
              {active && <button type="button" className={BTN} disabled={!has(P.analyze) || !!t.cancel_requested} onClick={() => setConfirm(true)}>{t.cancel_requested ? 'Cancelling…' : 'Cancel task'}</button>}
            </div>
          </>
        )}
      </State>
      <ConfirmDialog open={confirm} title="Cancel this task?" confirmLabel="Cancel task" busy={cancel.isPending} onCancel={() => setConfirm(false)} onConfirm={() => cancel.mutate()}>
        <p>A queued task stops at once. A running task stops at its next stage boundary and its partial results are discarded.</p>
      </ConfirmDialog>
    </Drawer>
  );
}
