'use client';

import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Background, Controls, Handle, MiniMap, Position, ReactFlow, useEdgesState, useNodesState, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditItem, AuditTable, platformAuditApi } from '@/lib/api/platform-audit';
import { BASIS_LABEL, collapseTypes, dependencyClosure, edgeBases, filterGraph, GNode, layoutGraph, NODE_COLOR, NODE_TYPE_LABEL, nodeTypes, typeCounts } from '@/lib/platform-audit/graph';
import { Badge, Drawer, Empty, ErrorBox, EvidenceList, KV, StatusBadge, toneFor } from './shared';

const MAX_RENDERED_NODES = 400;

function ArchNode({ data }: NodeProps) {
  const d = data as unknown as { node: GNode; dim: boolean; selected: boolean };
  const color = NODE_COLOR[d.node.type] || '#687a94';
  return (
    <div
      className="w-[190px] rounded-lg border bg-deep-space px-2 py-1.5"
      style={{ borderColor: color, opacity: d.dim ? 0.25 : 1, boxShadow: d.selected ? `0 0 14px ${color}` : undefined }}
      title={`${NODE_TYPE_LABEL[d.node.type] || d.node.type}: ${d.node.label}`}
    >
      <Handle type="target" position={Position.Left} />
      <p className="truncate text-xs font-semibold text-text-primary">{d.node.label}</p>
      <p className="truncate text-[10px] uppercase text-text-secondary">{NODE_TYPE_LABEL[d.node.type] || d.node.type}</p>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}
const nodeTypeMap = { arch: ArchNode };

export function ArchitectureExplorer() {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['pa', 'graph'], queryFn: () => platformAuditApi.graph() });
  const [types, setTypes] = useState<Set<string>>(new Set());
  const [bases, setBases] = useState<Set<string>>(new Set());
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState('');
  const [hideIsolated, setHideIsolated] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [highlight, setHighlight] = useState<'off' | 'out' | 'in' | 'both'>('both');
  const [depth, setDepth] = useState(1);

  const base = useMemo(() => ({ nodes: data?.nodes ?? [], edges: data?.edges ?? [] }), [data]);
  const shown = useMemo(() => collapseTypes(filterGraph(base, { types, bases, query, hideIsolated }), collapsed), [base, types, bases, query, hideIsolated, collapsed]);
  const tooBig = shown.nodes.length > MAX_RENDERED_NODES;
  const closure = useMemo(
    () => (selected && highlight !== 'off' ? dependencyClosure(shown, selected, highlight, depth) : null),
    [shown, selected, highlight, depth],
  );

  const rfNodes: Node[] = useMemo(() => {
    if (tooBig) return [];
    const pos = Object.fromEntries(layoutGraph(shown).map((p) => [p.id, p]));
    return shown.nodes.map((n) => ({
      id: n.id,
      type: 'arch',
      position: { x: pos[n.id]?.x ?? 0, y: pos[n.id]?.y ?? 0 },
      data: { node: n, dim: !!closure && !closure.nodes.has(n.id), selected: n.id === selected } as unknown as Record<string, unknown>,
    }));
  }, [shown, closure, selected, tooBig]);
  const rfEdges: Edge[] = useMemo(
    () =>
      shown.edges.map((e, i) => ({
        id: `${e.source}>${e.target}>${i}`,
        source: e.source,
        target: e.target,
        animated: e.basis === 'VERIFIED_RELATIONSHIP' && !!closure?.edges.has(i),
        style: {
          strokeDasharray: e.basis === 'VERIFIED_RELATIONSHIP' ? undefined : '5 4',
          opacity: closure && !closure.edges.has(i) ? 0.12 : 0.85,
          stroke: e.basis === 'VERIFIED_RELATIONSHIP' ? '#34d399' : e.basis === 'INFERRED_RELATIONSHIP' ? '#f7b540' : '#f65466',
        },
        data: { type: e.type, basis: e.basis },
      })),
    [shown, closure],
  );
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>(rfNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(rfEdges);
  useEffect(() => setNodes(rfNodes), [rfNodes, setNodes]);
  useEffect(() => setEdges(rfEdges), [rfEdges, setEdges]);

  if (isLoading) return <LoadingSpinner />;
  if (error) return <ErrorBox error={error} onRetry={() => refetch()} />;
  if (!data?.run_id) return <GlassCard><Empty>No completed audit run yet. Start one from Audit Runs.</Empty></GlassCard>;

  const allTypes = nodeTypes(base);
  const counts = typeCounts(base);
  const toggle = (s: Set<string>, v: string, set: (n: Set<string>) => void) => {
    const n = new Set(s);
    n.has(v) ? n.delete(v) : n.add(v);
    set(n);
  };
  const selectedNode = shown.nodes.find((n) => n.id === selected) || null;

  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-3 text-xs text-text-secondary">
          Every node is a discovered component and every edge a persisted relationship with a stated basis. Solid green = verified; dashed amber = inferred (naming convention or SQL/import analysis).
          Scanned {data.scanned_at ? new Date(data.scanned_at * 1000).toLocaleString() : 'n/a'}. {shown.nodes.length} nodes, {shown.edges.length} edges shown.
        </p>
        <div className="flex flex-wrap items-end gap-3">
          <input aria-label="Search components" placeholder="Search components…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-56 rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
          <label className="text-xs text-text-secondary">
            Highlight
            <select value={highlight} onChange={(e) => setHighlight(e.target.value as typeof highlight)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
              <option value="both">dependencies + dependents</option>
              <option value="out">depends on</option>
              <option value="in">depended on by</option>
              <option value="off">off</option>
            </select>
          </label>
          <label className="text-xs text-text-secondary">
            Depth
            <select value={depth} onChange={(e) => setDepth(Number(e.target.value))} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
              {[1, 2, 3].map((d) => <option key={d} value={d}>{d}</option>)}
            </select>
          </label>
          <label className="flex items-center gap-1 text-xs text-text-secondary">
            <input type="checkbox" checked={hideIsolated} onChange={(e) => setHideIsolated(e.target.checked)} /> hide components with no relationships
          </label>
        </div>
        <div className="mt-3 flex flex-wrap gap-2" role="group" aria-label="Component types">
          {allTypes.map((t) => {
            const on = types.size === 0 || types.has(t);
            return (
              <span key={t} className="inline-flex overflow-hidden rounded-full border text-xs" style={{ borderColor: NODE_COLOR[t] || '#687a94', opacity: on ? 1 : 0.4 }}>
                <button type="button" aria-pressed={types.has(t)} onClick={() => toggle(types, t, setTypes)} className="px-2 py-0.5" title="Filter to this type">
                  {NODE_TYPE_LABEL[t] || t} ({counts[t]})
                </button>
                <button type="button" aria-pressed={collapsed.has(t)} onClick={() => toggle(collapsed, t, setCollapsed)} className="border-l px-1.5 py-0.5" style={{ borderColor: NODE_COLOR[t] || '#687a94' }} title={collapsed.has(t) ? 'Expand group' : 'Collapse into one node'}>
                  {collapsed.has(t) ? '+' : '–'}
                </button>
              </span>
            );
          })}
        </div>
        <div className="mt-2 flex flex-wrap gap-2 text-xs text-text-secondary" role="group" aria-label="Relationship basis">
          Relationships:
          {edgeBases(base).map((b) => (
            <button key={b} type="button" aria-pressed={bases.has(b)} onClick={() => toggle(bases, b, setBases)} className={`rounded-full border px-2 py-0.5 ${bases.size === 0 || bases.has(b) ? toneFor(b) : 'opacity-40'}`}>
              {BASIS_LABEL[b] || b}
            </button>
          ))}
        </div>
      </GlassCard>

      {tooBig ? (
        <GlassCard><Empty>{shown.nodes.length} nodes match, which is too many to draw legibly (limit {MAX_RENDERED_NODES}). Filter by type, search, or collapse a group.</Empty></GlassCard>
      ) : shown.nodes.length === 0 ? (
        <GlassCard><Empty>No components match the current filters.</Empty></GlassCard>
      ) : (
        <div className="h-[620px] overflow-hidden rounded-xl border border-glass-border bg-deep-space" aria-label="Architecture graph">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypeMap}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={(_, n) => setSelected(n.id)}
            onPaneClick={() => setSelected(null)}
            fitView
            minZoom={0.1}
            maxZoom={2}
            nodesConnectable={false}
          >
            <Background gap={24} color="#263047" />
            <MiniMap nodeColor={(n) => NODE_COLOR[(n.data as unknown as { node: GNode }).node.type] || '#687a94'} pannable zoomable />
            <Controls showInteractive={false} />
          </ReactFlow>
        </div>
      )}

      {selectedNode && <NodeDetail node={selectedNode} graph={shown} scannedAt={data.scanned_at} onClose={() => setSelected(null)} />}
    </div>
  );
}

function NodeDetail({ node, graph, scannedAt, onClose }: { node: GNode; graph: { nodes: GNode[]; edges: { source: string; target: string; type: string; basis: string }[] }; scannedAt?: number | null; onClose: () => void }) {
  const isTable = !!node.table_id;
  const { data, isLoading, error } = useQuery<AuditItem | AuditTable>({
    queryKey: ['pa', 'node', node.id],
    queryFn: () => (node.table_id ? platformAuditApi.getTable(node.table_id) : platformAuditApi.getItem(node.item_id as string)),
    enabled: !!(node.table_id || node.item_id),
  });
  const label = (id: string) => graph.nodes.find((n) => n.id === id)?.label || id;
  const out = graph.edges.filter((e) => e.source === node.id);
  const inn = graph.edges.filter((e) => e.target === node.id);
  const item: any = data;
  const d = item?.data || {};
  const path = isTable ? item?.defined_in : d.source_dir || d.source_path || d.router_file || d.file;
  const tech = isTable ? 'SQL table' : { frontend_module: 'Next.js / TypeScript', backend_service: 'FastAPI router (Python)', engine: 'Python package', deployment: 'Container / CI config', middleware: 'Starlette middleware', worker: 'Python class', agent: 'Python class' }[node.type as string];
  return (
    <Drawer title={node.label} onClose={onClose}>
      <dl>
        <KV label="Component type">{NODE_TYPE_LABEL[node.type] || node.type}</KV>
        <KV label="Repository path">{path ? <code className="text-xs">{path}</code> : 'n/a (derived)'}</KV>
        <KV label="Technology">{tech || 'n/a'}</KV>
        <KV label="Version">n/a (not recorded by static discovery)</KV>
        <KV label="Entry point">{d.router_file || (d.route ? `route ${d.route}` : null) || (isTable ? item?.defined_in : null) || 'n/a'}</KV>
        <KV label="Status"><StatusBadge value={node.status || (isTable ? (item?.in_alembic ? 'ALEMBIC' : 'RUNTIME_DDL_ONLY') : null)} /></KV>
        <KV label="Verification"><StatusBadge value={node.verification} /></KV>
        <KV label="Last scan">{scannedAt ? new Date(scannedAt * 1000).toLocaleString() : 'n/a'}</KV>
      </dl>
      <h3 className="mb-1 mt-4 text-sm font-medium">Depends on ({out.length})</h3>
      {out.length === 0 ? <Empty>None recorded.</Empty> : <ul className="space-y-1 text-xs">{out.map((e, i) => <li key={i}><Badge tone={toneFor(e.basis)}>{BASIS_LABEL[e.basis] || e.basis}</Badge> {e.type.replace(/_/g, ' ')} → <b>{label(e.target)}</b></li>)}</ul>}
      <h3 className="mb-1 mt-4 text-sm font-medium">Depended on by ({inn.length})</h3>
      {inn.length === 0 ? <Empty>None recorded.</Empty> : <ul className="space-y-1 text-xs">{inn.map((e, i) => <li key={i}><Badge tone={toneFor(e.basis)}>{BASIS_LABEL[e.basis] || e.basis}</Badge> <b>{label(e.source)}</b> {e.type.replace(/_/g, ' ')}</li>)}</ul>}
      {isTable && item && (
        <>
          <h3 className="mb-1 mt-4 text-sm font-medium">Columns ({item.data.columns.length})</h3>
          <p className="text-xs text-text-secondary">{item.data.columns.map((c: any) => `${c.name} ${c.type}`).join(', ') || 'none parsed'}</p>
        </>
      )}
      {node.type === 'backend_service' && d.endpoint_count !== undefined && (
        <p className="mt-3 text-xs text-text-secondary">{d.endpoint_count} endpoints; {d.unauthenticated_endpoints} without in-code auth; permissions: {(d.permissions || []).join(', ') || 'none'}</p>
      )}
      <h3 className="mb-1 mt-4 text-sm font-medium">Associated findings</h3>
      {isLoading ? <LoadingSpinner size="sm" /> : error ? <Empty>Could not load details.</Empty> : (item?.findings?.length ? (
        <ul className="space-y-1 text-xs">{item.findings.map((f: any) => <li key={f.finding_id}><Badge>{f.severity}</Badge> {f.title}</li>)}</ul>
      ) : <Empty>None attached.</Empty>)}
      <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
      <EvidenceList items={item?.evidence} />
    </Drawer>
  );
}
