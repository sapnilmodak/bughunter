'use client';

import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Background, Controls, Handle, MiniMap, Position, ReactFlow, useEdgesState, useNodesState, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditItem, AuditRelationship, AuditTable, platformAuditApi } from '@/lib/api/platform-audit';
import { fetchAllPages } from '@/lib/platform-audit/export';
import { layoutGraph } from '@/lib/platform-audit/graph';
import { Badge, Col, Drawer, Empty, ErrorBox, EvidenceList, KV, PagedList, StatusBadge, toneFor } from './shared';

type Sub = 'tables' | 'er' | 'comparison' | 'migrations';
const SUBS: { id: Sub; label: string }[] = [
  { id: 'tables', label: 'Tables' },
  { id: 'er', label: 'ER diagram' },
  { id: 'comparison', label: 'Schema comparison' },
  { id: 'migrations', label: 'Migration history' },
];

export function DatabaseExplorer({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [sub, setSub] = useState<Sub>('tables');
  const [selected, setSelected] = useState<AuditTable | null>(null);
  const overview = useQuery({ queryKey: ['pa', 'db-schemas'], queryFn: () => platformAuditApi.schemas() });
  const inv = overview.data?.items?.[0]?.data as any;

  useEffect(() => onCrumb(selected ? selected.name : null), [selected, onCrumb]);

  return (
    <div className="space-y-3">
      <GlassCard>
        {overview.isLoading ? <LoadingSpinner size="sm" /> : overview.error ? <ErrorBox error={overview.error} onRetry={() => overview.refetch()} /> : !inv ? <Empty>No database inventory yet.</Empty> : (
          <dl className="grid grid-cols-2 gap-x-6 text-sm md:grid-cols-4">
            <KV label="Engines">{(inv.engines || []).map((e: any) => e.engine).join(', ') || 'none found'}</KV>
            <KV label="Schemas">{(inv.schemas || []).join('; ')}</KV>
            <KV label="Tables">{inv.table_count}</KV>
            <KV label="Foreign keys">{inv.foreign_keys}</KV>
            <KV label="Migrations">{inv.migration_count} (head {(inv.alembic_heads || []).join(', ') || 'n/a'})</KV>
            <KV label="Runtime-DDL only">{inv.tables_runtime_ddl_only}</KV>
            <KV label="Unindexed FKs">{inv.unindexed_foreign_keys}</KV>
            <KV label="Chain breaks">{(inv.chain_breaks || []).length}</KV>
          </dl>
        )}
        {inv?.note && <p className="mt-2 text-xs text-text-secondary">{inv.note}</p>}
      </GlassCard>
      <nav className="flex gap-2" aria-label="Database views">
        {SUBS.map((s) => (
          <button key={s.id} type="button" aria-current={sub === s.id} onClick={() => setSub(s.id)} className={`rounded-full border px-3 py-1 text-sm ${sub === s.id ? 'border-accent/50 text-accent' : 'border-veil/15 text-text-secondary'}`}>
            {s.label}
          </button>
        ))}
      </nav>
      {sub === 'tables' && <TableList onSelect={setSelected} />}
      {sub === 'er' && <ErDiagram onSelect={(t) => setSelected(t)} />}
      {sub === 'comparison' && <Comparison />}
      {sub === 'migrations' && <Migrations />}
      {selected && <TableDetail table={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}

function TableList({ onSelect }: { onSelect: (t: AuditTable) => void }) {
  const cols: Col<AuditTable>[] = [
    { header: 'Table', sort: 'name', cell: (t) => <code className="text-xs">{t.name}</code>, exportValue: (t) => t.name },
    { header: 'Columns', cell: (t) => t.data.columns?.length ?? 0, exportValue: (t) => t.data.columns?.length ?? 0 },
    { header: 'Primary key', cell: (t) => t.data.primary_key?.join(', ') || <Badge tone={toneFor('MISSING')}>none</Badge>, exportValue: (t) => t.data.primary_key?.join(' ') },
    { header: 'FKs', cell: (t) => t.data.foreign_keys?.length ?? 0, exportValue: (t) => t.data.foreign_keys?.length ?? 0 },
    { header: 'Indexes', cell: (t) => t.data.indexes?.length ?? 0, exportValue: (t) => t.data.indexes?.length ?? 0 },
    { header: 'Schema source', sort: 'defined_in', cell: (t) => (t.in_alembic ? 'Alembic' : <Badge tone={toneFor('INFERRED')}>runtime DDL only</Badge>), exportValue: (t) => (t.in_alembic ? 'alembic' : 'runtime_ddl_only') },
    { header: 'Defined in', cell: (t) => <span className="text-xs text-text-secondary">{t.defined_in}</span>, exportValue: (t) => t.defined_in },
  ];
  return <PagedList<AuditTable> queryKey={['pa', 'tables']} fetcher={(p) => platformAuditApi.tables({ q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc })} columns={cols} onSelect={onSelect} exportName="database-tables" defaultSort="name" />;
}

function TableDetail({ table, onClose }: { table: AuditTable; onClose: () => void }) {
  const { data, isLoading } = useQuery({ queryKey: ['pa', 'table', table.table_id], queryFn: () => platformAuditApi.getTable(table.table_id) });
  const t = data || table;
  return (
    <Drawer title={t.name} onClose={onClose}>
      <dl>
        <KV label="Defined in"><code className="text-xs">{t.defined_in}</code></KV>
        <KV label="Schema source">{t.in_alembic ? 'Alembic migration' : 'Runtime CREATE TABLE only'}{t.in_alembic && t.in_runtime_ddl ? ' (also runtime DDL)' : ''}</KV>
        <KV label="Primary key">{t.data.primary_key?.join(', ') || 'none declared'}</KV>
      </dl>
      <h3 className="mb-1 mt-4 text-sm font-medium">Columns ({t.data.columns?.length ?? 0})</h3>
      <table className="w-full text-xs">
        <thead><tr className="text-left text-text-secondary"><th>Name</th><th>Type</th><th>Nullable</th></tr></thead>
        <tbody>{(t.data.columns || []).map((c) => <tr key={c.name} className="border-t border-veil/10"><td className="py-1"><code>{c.name}</code></td><td>{c.type}</td><td>{c.nullable ? 'yes' : 'no'}</td></tr>)}</tbody>
      </table>
      <h3 className="mb-1 mt-4 text-sm font-medium">Foreign keys</h3>
      {t.data.foreign_keys?.length ? <ul className="text-xs">{t.data.foreign_keys.map((f, i) => <li key={i}><code>{f.column}</code> → <code>{f.ref_table}.{f.ref_column}</code></li>)}</ul> : <Empty>None declared.</Empty>}
      <h3 className="mb-1 mt-4 text-sm font-medium">Indexes</h3>
      {t.data.indexes?.length ? <ul className="text-xs">{t.data.indexes.map((i) => <li key={i.name}><code>{i.name}</code> ({i.columns.join(', ')}){i.unique ? ' unique' : ''}</li>)}</ul> : <Empty>None declared.</Empty>}
      <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
      {isLoading ? <LoadingSpinner size="sm" /> : <EvidenceList items={data?.evidence} />}
      <p className="mt-3 text-xs text-text-secondary">Schema metadata only. No row data is read or shown.</p>
    </Drawer>
  );
}

function TableNode({ data }: NodeProps) {
  const d = data as unknown as { name: string; cols: number; fks: number; dim: boolean };
  return (
    <div className="w-[190px] rounded-lg border border-emerald-400/50 bg-deep-space px-2 py-1.5" style={{ opacity: d.dim ? 0.3 : 1 }}>
      <Handle type="target" position={Position.Left} />
      <p className="truncate text-xs font-semibold text-text-primary">{d.name}</p>
      <p className="text-[10px] text-text-secondary">{d.cols} columns · {d.fks} FK</p>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}
const erNodeTypes = { table: TableNode };

function ErDiagram({ onSelect }: { onSelect: (t: AuditTable) => void }) {
  const [query, setQuery] = useState('');
  const [onlyRelated, setOnlyRelated] = useState(true);
  const [basis, setBasis] = useState('');
  const tablesQ = useQuery({ queryKey: ['pa', 'er-tables'], queryFn: () => fetchAllPages((l, o) => platformAuditApi.tables({ limit: l, offset: o, sort: 'name' }), 500, 2000) });
  const relsQ = useQuery({ queryKey: ['pa', 'er-rels'], queryFn: () => fetchAllPages<AuditRelationship>((l, o) => platformAuditApi.relationships({ rel_type: 'foreign_key', limit: l, offset: o }), 500, 5000) });
  const model = useMemo(() => {
    const tables = tablesQ.data?.rows ?? [];
    const rels = (relsQ.data?.rows ?? []).filter((r) => !basis || r.basis === basis);
    const names = new Set(tables.map((t) => t.name));
    const edges = rels.filter((r) => names.has(r.src_key) && names.has(r.dst_key));
    const linked = new Set(edges.flatMap((e) => [e.src_key, e.dst_key]));
    const q = query.trim().toLowerCase();
    const vis = tables.filter((t) => (!onlyRelated || linked.has(t.name)) && (!q || t.name.toLowerCase().includes(q)));
    const ids = new Set(vis.map((t) => t.name));
    const es = edges.filter((e) => ids.has(e.src_key) && ids.has(e.dst_key));
    const g = { nodes: vis.map((t) => ({ id: t.name, type: 'db_table', label: t.name })), edges: es.map((e) => ({ source: e.src_key, target: e.dst_key, type: 'foreign_key', basis: e.basis })) };
    const pos = Object.fromEntries(layoutGraph(g).map((p) => [p.id, p]));
    const nodes: Node[] = vis.map((t) => ({ id: t.name, type: 'table', position: { x: pos[t.name]?.x ?? 0, y: pos[t.name]?.y ?? 0 }, data: { name: t.name, cols: t.data.columns?.length ?? 0, fks: t.data.foreign_keys?.length ?? 0, dim: false, table: t } as unknown as Record<string, unknown> }));
    const rfEdges: Edge[] = es.map((e, i) => ({ id: `${e.src_key}>${e.dst_key}>${i}`, source: e.src_key, target: e.dst_key, label: (e.data as any)?.from_column, style: { stroke: e.basis === 'VERIFIED_RELATIONSHIP' ? '#34d399' : '#f65466' } }));
    return { nodes, edges: rfEdges, total: tables.length, linkedCount: linked.size };
  }, [tablesQ.data, relsQ.data, query, onlyRelated, basis]);
  const [nodes, setNodes, onNodesChange] = useNodesState<Node>(model.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(model.edges);
  useEffect(() => { setNodes(model.nodes); }, [model.nodes, setNodes]);
  useEffect(() => { setEdges(model.edges); }, [model.edges, setEdges]);

  if (tablesQ.isLoading || relsQ.isLoading) return <LoadingSpinner />;
  if (tablesQ.error || relsQ.error) return <ErrorBox error={tablesQ.error || relsQ.error} onRetry={() => { tablesQ.refetch(); relsQ.refetch(); }} />;
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">
          Built from declared foreign keys only ({model.linkedCount} of {model.total} tables participate in at least one). Many tables in this codebase declare no foreign keys, so their relationships are not representable here.
        </p>
        <div className="flex flex-wrap items-center gap-3">
          <input aria-label="Filter tables" placeholder="Filter tables…" value={query} onChange={(e) => setQuery(e.target.value)} className="w-56 rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
          <label className="flex items-center gap-1 text-xs text-text-secondary"><input type="checkbox" checked={onlyRelated} onChange={(e) => setOnlyRelated(e.target.checked)} /> only tables with foreign keys</label>
          <label className="text-xs text-text-secondary">Relationship
            <select value={basis} onChange={(e) => setBasis(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
              <option value="">all</option><option value="VERIFIED_RELATIONSHIP">verified (target table found)</option><option value="UNVERIFIED_RELATIONSHIP">unverified (target table not found)</option>
            </select>
          </label>
        </div>
      </GlassCard>
      {model.nodes.length === 0 ? <GlassCard><Empty>No tables match.</Empty></GlassCard> : (
        <div className="h-[560px] overflow-hidden rounded-xl border border-glass-border bg-deep-space" aria-label="ER diagram">
          <ReactFlow nodes={nodes} edges={edges} nodeTypes={erNodeTypes} onNodesChange={onNodesChange} onEdgesChange={onEdgesChange} onNodeClick={(_, n) => onSelect((n.data as any).table)} fitView minZoom={0.1} nodesConnectable={false}>
            <Background gap={24} color="#263047" /><MiniMap pannable zoomable /><Controls showInteractive={false} />
          </ReactFlow>
        </div>
      )}
    </div>
  );
}

function Comparison() {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['pa', 'db-compare'], queryFn: () => platformAuditApi.comparison() });
  if (isLoading) return <LoadingSpinner />;
  if (error) return <ErrorBox error={error} onRetry={() => refetch()} />;
  if (!data?.run_id) return <GlassCard><Empty>No completed audit run yet.</Empty></GlassCard>;
  return (
    <GlassCard>
      <p className="mb-3 text-sm text-text-secondary">Two sources define this schema: Alembic migrations and runtime <code>CREATE TABLE IF NOT EXISTS</code> statements in application code. Tables only in runtime DDL cannot be reproduced or rolled back by Alembic.</p>
      <dl>
        <KV label="In both sources">{data.both.length}</KV>
        <KV label="Alembic only">{data.alembic_only.length}</KV>
        <KV label="Runtime DDL only"><Badge tone={toneFor(data.runtime_ddl_only.length ? 'INFERRED' : 'COMPLETED')}>{data.runtime_ddl_only.length}</Badge></KV>
      </dl>
      {data.runtime_ddl_only.length > 0 && (
        <ul className="mt-3 grid gap-1 text-xs md:grid-cols-2">{data.runtime_ddl_only.map((t) => <li key={t.name}><code>{t.name}</code> <span className="text-text-secondary">{t.defined_in}</span></li>)}</ul>
      )}
      <p className="mt-3 text-xs text-text-secondary">{data.limitation}</p>
    </GlassCard>
  );
}

function Migrations() {
  const cols: Col<AuditItem>[] = [
    { header: 'Revision', sort: 'name', cell: (m) => <code className="text-xs">{m.name}</code>, exportValue: (m) => m.name },
    { header: 'Parent', cell: (m) => m.data.down_revision || 'base', exportValue: (m) => m.data.down_revision },
    { header: 'Reversible', cell: (m) => (m.data.has_downgrade ? 'yes' : <Badge tone={toneFor('INFERRED')}>no downgrade()</Badge>), exportValue: (m) => m.data.has_downgrade },
    { header: 'File', cell: (m) => <span className="text-xs text-text-secondary">{m.data.file}</span>, exportValue: (m) => m.data.file },
    { header: 'Status', cell: (m) => <StatusBadge value={m.status} /> },
  ];
  return <PagedList<AuditItem> queryKey={['pa', 'migrations']} fetcher={(p) => platformAuditApi.inventory('migration', { q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc })} columns={cols} exportName="migrations" defaultSort="name" />;
}
