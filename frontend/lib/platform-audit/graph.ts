/**
 * Pure helpers for the Architecture Explorer. No React, no DOM: everything here is unit-tested.
 * Nodes/edges come from the audit API; this module never invents either.
 */
import dagre from 'dagre';

export interface GNode {
  id: string;
  type: string;
  label: string;
  status?: string | null;
  verification?: string | null;
  item_id?: string;
  table_id?: string;
  /** Present only on synthetic group nodes created by collapseTypes. */
  count?: number;
}

export interface GEdge {
  source: string;
  target: string;
  type: string;
  basis: string;
}

export interface Graph {
  nodes: GNode[];
  edges: GEdge[];
}

export interface GraphFilter {
  /** Node types to keep; empty/undefined = all. */
  types?: Set<string>;
  /** Relationship bases to keep (e.g. VERIFIED_RELATIONSHIP); empty/undefined = all. */
  bases?: Set<string>;
  /** Case-insensitive substring match on label or type. */
  query?: string;
  hideIsolated?: boolean;
}

export const NODE_TYPE_LABEL: Record<string, string> = {
  frontend_module: 'Frontend module',
  api_client: 'Frontend API client',
  backend_service: 'Backend router',
  engine: 'Security engine',
  db_table: 'Database table',
  deployment: 'Deployment file',
  middleware: 'Middleware',
  worker: 'Worker class',
  agent: 'Agent class',
};

export const NODE_COLOR: Record<string, string> = {
  frontend_module: '#4EA8F2',
  api_client: '#7CC4F8',
  backend_service: '#2dd4bf',
  engine: '#B07CF2',
  db_table: '#34d399',
  deployment: '#d6b86e',
  middleware: '#E36DA8',
  worker: '#5FD1C4',
  agent: '#f7b540',
};

export const BASIS_LABEL: Record<string, string> = {
  VERIFIED_RELATIONSHIP: 'Verified',
  INFERRED_RELATIONSHIP: 'Inferred',
  UNVERIFIED_RELATIONSHIP: 'Unverified',
  SIMULATED_RELATIONSHIP: 'Simulated',
};

export function nodeTypes(g: Graph): string[] {
  return Array.from(new Set(g.nodes.map((n) => n.type))).sort();
}

export function edgeBases(g: Graph): string[] {
  return Array.from(new Set(g.edges.map((e) => e.basis))).sort();
}

/** Keep nodes/edges matching the filter. Edges whose endpoints were removed are dropped (never dangling). */
export function filterGraph(g: Graph, f: GraphFilter): Graph {
  const q = (f.query || '').trim().toLowerCase();
  const typeOk = (n: GNode) => !f.types || f.types.size === 0 || f.types.has(n.type);
  const matches = (n: GNode) => !q || n.label.toLowerCase().includes(q) || n.type.toLowerCase().includes(q);
  let nodes = g.nodes.filter((n) => typeOk(n));
  let ids = new Set(nodes.map((n) => n.id));
  const edges = g.edges.filter(
    (e) => ids.has(e.source) && ids.has(e.target) && (!f.bases || f.bases.size === 0 || f.bases.has(e.basis)),
  );
  if (q) {
    // A search keeps matching nodes plus their direct neighbours so context stays visible.
    const hit = new Set(nodes.filter(matches).map((n) => n.id));
    const keep = new Set(hit);
    for (const e of edges) {
      if (hit.has(e.source)) keep.add(e.target);
      if (hit.has(e.target)) keep.add(e.source);
    }
    nodes = nodes.filter((n) => keep.has(n.id));
    ids = new Set(nodes.map((n) => n.id));
    return finish({ nodes, edges: edges.filter((e) => ids.has(e.source) && ids.has(e.target)) }, f);
  }
  return finish({ nodes, edges }, f);
}

function finish(g: Graph, f: GraphFilter): Graph {
  if (!f.hideIsolated) return g;
  const linked = new Set<string>();
  g.edges.forEach((e) => {
    linked.add(e.source);
    linked.add(e.target);
  });
  return { nodes: g.nodes.filter((n) => linked.has(n.id)), edges: g.edges };
}

/** Ids reachable from `id` following edges in the given direction, up to `depth` hops (the selected node is included). */
export function dependencyClosure(g: Graph, id: string, direction: 'out' | 'in' | 'both' = 'both', depth = 1): { nodes: Set<string>; edges: Set<number> } {
  const nodes = new Set<string>([id]);
  const edges = new Set<number>();
  let frontier = [id];
  for (let d = 0; d < depth && frontier.length; d++) {
    const next: string[] = [];
    g.edges.forEach((e, i) => {
      const fwd = (direction === 'out' || direction === 'both') && frontier.includes(e.source);
      const back = (direction === 'in' || direction === 'both') && frontier.includes(e.target);
      if (fwd || back) {
        edges.add(i);
        for (const x of [e.source, e.target]) {
          if (!nodes.has(x)) {
            nodes.add(x);
            next.push(x);
          }
        }
      }
    });
    frontier = next;
  }
  return { nodes, edges };
}

/** Replace all nodes of each collapsed type with one group node `group:<type>`; edges are re-pointed and de-duplicated. */
export function collapseTypes(g: Graph, collapsed: Set<string>): Graph {
  if (collapsed.size === 0) return g;
  const groupOf = (n: GNode) => (collapsed.has(n.type) ? `group:${n.type}` : n.id);
  const byId = new Map(g.nodes.map((n) => [n.id, n]));
  const nodes: GNode[] = g.nodes.filter((n) => !collapsed.has(n.type));
  collapsed.forEach((t) => {
    const count = g.nodes.filter((n) => n.type === t).length;
    if (count) nodes.push({ id: `group:${t}`, type: t, label: `${NODE_TYPE_LABEL[t] || t} (${count})`, count });
  });
  const seen = new Set<string>();
  const edges: GEdge[] = [];
  for (const e of g.edges) {
    const s = byId.get(e.source);
    const t = byId.get(e.target);
    if (!s || !t) continue;
    const ns = groupOf(s);
    const nt = groupOf(t);
    if (ns === nt) continue; // an edge internal to a collapsed group disappears into it
    const key = `${ns}|${nt}|${e.type}|${e.basis}`;
    if (!seen.has(key)) {
      seen.add(key);
      edges.push({ ...e, source: ns, target: nt });
    }
  }
  return { nodes, edges };
}

export interface Positioned {
  id: string;
  x: number;
  y: number;
}

/** Layered left-to-right layout (dagre). Deterministic for a given input order. */
export function layoutGraph(g: Graph, nodeWidth = 190, nodeHeight = 38): Positioned[] {
  const dg = new dagre.graphlib.Graph();
  dg.setGraph({ rankdir: 'LR', nodesep: 14, ranksep: 90 });
  dg.setDefaultEdgeLabel(() => ({}));
  g.nodes.forEach((n) => dg.setNode(n.id, { width: nodeWidth, height: nodeHeight }));
  g.edges.forEach((e) => {
    if (dg.hasNode(e.source) && dg.hasNode(e.target)) dg.setEdge(e.source, e.target);
  });
  dagre.layout(dg);
  return g.nodes.map((n) => {
    const p = dg.node(n.id);
    return { id: n.id, x: p.x - nodeWidth / 2, y: p.y - nodeHeight / 2 };
  });
}

/** Counts per node type, for legends and drill-down. */
export function typeCounts(g: Graph): Record<string, number> {
  const out: Record<string, number> = {};
  g.nodes.forEach((n) => {
    out[n.type] = (out[n.type] || 0) + 1;
  });
  return out;
}
