import { describe, expect, it } from 'vitest';
import { collapseTypes, dependencyClosure, edgeBases, filterGraph, layoutGraph, nodeTypes, typeCounts, Graph } from './graph';
import { csvCell, fetchAllPages, toCsv } from './export';

const g: Graph = {
  nodes: [
    { id: 'frontend_module:scans', type: 'frontend_module', label: 'scans' },
    { id: 'api_client:scans', type: 'api_client', label: 'scans' },
    { id: 'backend_service:scans.py', type: 'backend_service', label: 'scans' },
    { id: 'db_table:scans', type: 'db_table', label: 'scans_t' },
    { id: 'db_table:users', type: 'db_table', label: 'users' },
    { id: 'engine:sast', type: 'engine', label: 'sast' },
    { id: 'worker:Pool', type: 'worker', label: 'Pool' },
  ],
  edges: [
    { source: 'frontend_module:scans', target: 'api_client:scans', type: 'frontend_uses_api_client', basis: 'VERIFIED_RELATIONSHIP' },
    { source: 'backend_service:scans.py', target: 'db_table:scans', type: 'router_uses_table', basis: 'INFERRED_RELATIONSHIP' },
    { source: 'backend_service:scans.py', target: 'db_table:users', type: 'router_uses_table', basis: 'INFERRED_RELATIONSHIP' },
    { source: 'db_table:scans', target: 'db_table:users', type: 'foreign_key', basis: 'VERIFIED_RELATIONSHIP' },
  ],
};

describe('graph filtering', () => {
  it('filters by node type and never leaves dangling edges', () => {
    const out = filterGraph(g, { types: new Set(['db_table']) });
    expect(out.nodes.map((n) => n.id).sort()).toEqual(['db_table:scans', 'db_table:users']);
    expect(out.edges).toHaveLength(1);
    expect(out.edges.every((e) => out.nodes.some((n) => n.id === e.source) && out.nodes.some((n) => n.id === e.target))).toBe(true);
  });

  it('filters by relationship basis', () => {
    const out = filterGraph(g, { bases: new Set(['VERIFIED_RELATIONSHIP']) });
    expect(out.edges.map((e) => e.type).sort()).toEqual(['foreign_key', 'frontend_uses_api_client']);
  });

  it('search keeps matches plus their direct neighbours', () => {
    const out = filterGraph(g, { query: 'users' });
    expect(out.nodes.map((n) => n.id).sort()).toEqual(['backend_service:scans.py', 'db_table:scans', 'db_table:users']);
    expect(filterGraph(g, { query: 'zzz-no-match' }).nodes).toHaveLength(0);
  });

  it('hideIsolated drops nodes with no relationships', () => {
    const out = filterGraph(g, { hideIsolated: true });
    expect(out.nodes.map((n) => n.id)).not.toContain('engine:sast');
    expect(out.nodes.map((n) => n.id)).not.toContain('worker:Pool');
  });

  it('reports the types and bases that actually exist', () => {
    expect(nodeTypes(g)).toEqual(['api_client', 'backend_service', 'db_table', 'engine', 'frontend_module', 'worker']);
    expect(edgeBases(g)).toEqual(['INFERRED_RELATIONSHIP', 'VERIFIED_RELATIONSHIP']);
    expect(typeCounts(g).db_table).toBe(2);
  });
});

describe('dependency highlighting', () => {
  it('follows direction and depth', () => {
    const out1 = dependencyClosure(g, 'backend_service:scans.py', 'out', 1);
    expect([...out1.nodes].sort()).toEqual(['backend_service:scans.py', 'db_table:scans', 'db_table:users']);
    const out2 = dependencyClosure(g, 'frontend_module:scans', 'out', 3);
    expect([...out2.nodes].sort()).toEqual(['api_client:scans', 'frontend_module:scans']);
    const inbound = dependencyClosure(g, 'db_table:users', 'in', 2);
    expect(inbound.nodes.has('backend_service:scans.py')).toBe(true);
    expect(inbound.nodes.has('frontend_module:scans')).toBe(false);
  });
});

describe('expand / collapse', () => {
  it('replaces a type with one counted group node and de-duplicates edges', () => {
    const out = collapseTypes(g, new Set(['db_table']));
    const group = out.nodes.find((n) => n.id === 'group:db_table');
    expect(group?.count).toBe(2);
    expect(out.nodes.some((n) => n.type === 'db_table' && !n.id.startsWith('group:'))).toBe(false);
    // two router->table edges collapse into one router->group edge; the FK edge inside the group vanishes
    expect(out.edges.filter((e) => e.target === 'group:db_table')).toHaveLength(1);
    expect(out.edges.some((e) => e.type === 'foreign_key')).toBe(false);
  });

  it('is a no-op when nothing is collapsed', () => {
    expect(collapseTypes(g, new Set())).toBe(g);
  });
});

describe('layout', () => {
  it('positions every node, layering sources left of targets', () => {
    const pos = Object.fromEntries(layoutGraph(g).map((p) => [p.id, p]));
    expect(Object.keys(pos)).toHaveLength(g.nodes.length);
    expect(pos['frontend_module:scans'].x).toBeLessThan(pos['api_client:scans'].x);
    expect(pos['backend_service:scans.py'].x).toBeLessThan(pos['db_table:scans'].x);
    expect(Object.values(pos).every((p) => Number.isFinite(p.x) && Number.isFinite(p.y))).toBe(true);
  });
});

describe('CSV export', () => {
  it('quotes, escapes and defuses formula injection', () => {
    expect(csvCell('plain')).toBe('plain');
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell('=HYPERLINK("x")')).toBe(`"'=HYPERLINK(""x"")"`);
    expect(csvCell('@SUM(1)')).toBe("'@SUM(1)");
    expect(csvCell(null)).toBe('');
    expect(csvCell({ a: 1 })).toBe('"{""a"":1}"');
  });

  it('builds a header and one line per row', () => {
    const csv = toCsv([{ n: 'x', c: 2 }], [{ header: 'name', value: (r) => r.n }, { header: 'count', value: (r) => r.c }]);
    expect(csv).toBe('name,count\r\nx,2\r\n');
  });

  it('pages through every result up to a cap and flags truncation', async () => {
    const all = Array.from({ length: 1234 }, (_, i) => i);
    const calls: number[] = [];
    const page = async (limit: number, offset: number) => {
      calls.push(offset);
      return { items: all.slice(offset, offset + limit), total: all.length };
    };
    const full = await fetchAllPages(page, 500, 5000);
    expect(full.rows).toHaveLength(1234);
    expect(full.truncated).toBe(false);
    expect(calls).toEqual([0, 500, 1000]);
    const capped = await fetchAllPages(page, 500, 600);
    expect(capped.rows).toHaveLength(600);
    expect(capped.truncated).toBe(true);
  });

  it('never asks for more than 200 rows per page by default (the smallest list API cap)', async () => {
    const limits: number[] = [];
    const out = await fetchAllPages(async (limit: number, offset: number) => {
      limits.push(limit);
      return { items: Array.from({ length: Math.min(limit, 450 - offset) }, (_, i) => offset + i), total: 450 };
    });
    expect(Math.max(...limits)).toBeLessThanOrEqual(200);
    expect(out.rows).toHaveLength(450);
  });
});
