'use client';

import '@/components/features/analysis-kit/analysis.css';
import { useEffect, useMemo, useState } from 'react';
import dagre from 'dagre';
import { Background, Controls, MiniMap, ReactFlow, type Edge, type Node, type NodeProps, Handle, Position, useEdgesState, useNodesState } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Search } from 'lucide-react';
import type { DfdEdge, DfdNode } from '@/lib/api/saas-threat-models';

/** Theme tokens only, so light and dark both read correctly. */
const colors: Record<string, string> = {
  client: 'var(--blue)',
  frontend: 'var(--accent)',
  api: 'var(--green)',
  identity: 'var(--amber)',
  database: 'var(--red)',
  object_storage: 'var(--red)',
  ci_cd_pipeline: 'var(--blue)',
  message_queue: 'var(--accent)',
  third_party: 'var(--amber)',
};
const kindColor = (kind: string) => colors[kind] || 'var(--muted)';

function DfdNodeCard({ data, selected }: NodeProps) {
  const item = data as unknown as DfdNode;
  const color = kindColor(item.kind);
  const critical = item.criticality === 'critical';
  return (
    <div
      className="an-dfd-node"
      data-selected={selected || undefined}
      style={{ borderColor: selected ? 'var(--accent)' : 'var(--hair-strong)', borderLeft: `4px solid ${color}` }}
      title={`${item.label} (${item.kind} / ${item.zone})`}
    >
      <Handle type="target" position={Position.Left} />
      <p className="an-dfd-title">{item.label}</p>
      <p className="an-dfd-sub">
        {item.kind.replace(/_/g, ' ')} · {item.zone}
        {critical ? <span className="an-dfd-crit"> · critical</span> : null}
      </p>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}
const nodeTypes = { dfd: DfdNodeCard };

function layout(nodes: Node[], edges: Edge[]) {
  const graph = new dagre.graphlib.Graph();
  graph.setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: 'LR', nodesep: 50, ranksep: 100 });
  nodes.forEach((node) => graph.setNode(node.id, { width: 180, height: 70 }));
  edges.forEach((edge) => graph.setEdge(edge.source, edge.target));
  dagre.layout(graph);
  return nodes.map((node) => ({ ...node, position: { x: graph.node(node.id).x - 90, y: graph.node(node.id).y - 35 } }));
}

export function DfdGraph({
  dfd,
  onNodeSelect,
  selectedId,
}: {
  dfd: { nodes: DfdNode[]; edges: DfdEdge[] };
  onNodeSelect?: (node: DfdNode) => void;
  selectedId?: string | null;
}) {
  const initial = useMemo(() => {
    const nodes: Node[] = dfd.nodes.map((node) => ({ id: node.id, type: 'dfd', data: node as unknown as Record<string, unknown>, position: { x: 0, y: 0 } }));
    const edges: Edge[] = dfd.edges.map((edge, index) => ({
      id: `${edge.source}-${edge.target}-${index}`,
      source: edge.source,
      target: edge.target,
      label: `${edge.protocol} · ${edge.boundary}`,
      animated: edge.boundary.includes('auth') || edge.boundary.includes('tenant'),
      labelStyle: { fill: 'rgb(var(--c-muted))', fontSize: 10 },
      labelBgStyle: { fill: 'var(--card)', fillOpacity: 0.9 },
      labelBgPadding: [4, 2] as [number, number],
      labelBgBorderRadius: 4,
    }));
    return { nodes: layout(nodes, edges), edges };
  }, [dfd]);
  const [nodes, setNodes, onNodesChange] = useNodesState(initial.nodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(initial.edges);
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState('all');
  useEffect(() => {
    setNodes(initial.nodes);
    setEdges(initial.edges);
  }, [initial, setEdges, setNodes]);

  const kinds = useMemo(() => Array.from(new Set(dfd.nodes.map((n) => n.kind))), [dfd.nodes]);
  const q = query.trim().toLowerCase();
  const matches = (n: DfdNode) =>
    (kind === 'all' || n.kind === kind) && (!q || [n.label, n.kind, n.zone, ...(n.capability_tags || [])].join(' ').toLowerCase().includes(q));
  const visibleIds = new Set(dfd.nodes.filter(matches).map((n) => n.id));
  const filtering = Boolean(q) || kind !== 'all';

  const shownNodes = nodes.map((n) => ({
    ...n,
    selected: n.id === selectedId,
    style: { ...n.style, opacity: filtering && !visibleIds.has(n.id) ? 0.2 : 1 },
  }));
  const shownEdges = edges.map((e) => ({
    ...e,
    style: { ...e.style, opacity: filtering && !(visibleIds.has(e.source) && visibleIds.has(e.target)) ? 0.12 : 1 },
  }));

  return (
    <section className="an-canvas-panel an-flow" aria-label="Data flow diagram">
      <div className="an-toolbar">
        <label className="tz-search" style={{ maxWidth: 280, minWidth: 160 }}>
          <Search aria-hidden />
          <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Find component" aria-label="Find component" />
        </label>
        <div className="tz-group" role="group" aria-label="Component kind">
          <button type="button" className="tz-chip" aria-pressed={kind === 'all'} onClick={() => setKind('all')}>
            All <span className="tz-n">{dfd.nodes.length}</span>
          </button>
          {kinds.map((k) => (
            <button key={k} type="button" className="tz-chip" aria-pressed={kind === k} onClick={() => setKind(k)}>
              <span className="tz-dot" style={{ background: kindColor(k) }} />
              {k.replace(/_/g, ' ')}
            </button>
          ))}
        </div>
        <span className="grow" />
        <span className="tz-muted" style={{ fontSize: 12 }}>
          {dfd.nodes.length} components / {dfd.edges.length} flows
        </span>
      </div>
      <div style={{ height: 520 }} className="an-flow-body">
        <ReactFlow
          nodes={shownNodes}
          edges={shownEdges}
          nodeTypes={nodeTypes}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          fitView
          proOptions={{ hideAttribution: true }}
          onNodeClick={(_, node) => onNodeSelect?.(node.data as unknown as DfdNode)}
        >
          <Background gap={22} color="var(--hair-strong)" />
          <MiniMap pannable zoomable nodeColor={(node) => kindColor((node.data as unknown as DfdNode).kind)} maskColor="rgb(0 0 0 / 0.12)" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="an-legend">
        {kinds.map((k) => (
          <span key={k}>
            <i className="dot" style={{ background: kindColor(k) }} /> {k.replace(/_/g, ' ')}
          </span>
        ))}
        <span className="sp" />
        <span>Animated edges cross an auth or tenant boundary</span>
      </div>
    </section>
  );
}
