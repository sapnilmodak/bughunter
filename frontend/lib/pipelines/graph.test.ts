import { describe, expect, it } from 'vitest';
import {
  TEMPLATES, addableTypes, refusal, autoLayout, canConnect, fromTemplate, incompleteNodes, nextNodeId, parseWorkflow, recordHref, summarize, type PipelineGraph,
} from './graph';
import type { NodeCatalog } from '@/lib/api/scan-pipelines';

const spec = (accepts: string[]) => ({ label: '', group: '', accepts, permission: null, description: '', params: [] });
const catalog: NodeCatalog = { git_source: spec([]), sast: spec(['git_source']), verify: spec(['sast', 'verify']) };

const graph: PipelineGraph = {
  nodes: ['git_source', 'sast', 'verify', 'verify'].map((type, i) => ({
    id: ['g', 's', 'v1', 'v2'][i], type, position: { x: 0, y: 0 }, params: {},
  })),
  edges: [{ source: 's', target: 'v1' }, { source: 'v1', target: 'v2' }],
};

describe('pipeline graph helpers', () => {
  it('allows only compatible, new, loop-free connections', () => {
    expect(canConnect(catalog, graph, 'g', 's')).toBe(true);
    expect(canConnect(catalog, graph, 'g', 'v1')).toBe(false);
    expect(canConnect(catalog, graph, 's', 'v1')).toBe(false);
    expect(canConnect(catalog, graph, 'v2', 'v1')).toBe(false);
    expect(canConnect(catalog, graph, 'v1', 'v1')).toBe(false);
  });

  it('gives new nodes unused ids', () => {
    expect(nextNodeId('sast', ['sast-1', 'sast-2'])).toBe('sast-3');
  });

  it('builds templates whose connections point at their own nodes', () => {
    for (const template of TEMPLATES) {
      const built = fromTemplate(catalog, template);
      const ids = new Set(built.nodes.map((n) => n.id));
      expect(ids.size).toBe(built.nodes.length);
      expect(built.edges.every((e) => ids.has(e.source) && ids.has(e.target))).toBe(true);
    }
  });

  it('links records to their module pages', () => {
    expect(recordHref('code_audit', 'a b')).toBe('/code-audit/a%20b');
    expect(recordHref('gate', 'x')).toBeNull();
  });

  it('describes a step and says what is still missing', () => {
    const withParam: NodeCatalog = {
      web: { ...spec([]), params: [{ key: 'target', label: 'Authorized URL', kind: 'string', default: '', required: true }] },
    };
    expect(summarize(withParam, 'web', { target: '' }, {})).toEqual({ text: 'Set authorized url', missing: true });
    expect(summarize(withParam, 'web', { target: 'https://a' }, {})).toEqual({ text: 'https://a', missing: false });
    expect(summarize(catalog, 'gate', { max_critical: 0, max_high: null }, {}).text).toBe('critical ≤ 0');
  });

  it('lists the steps that still need a required setting', () => {
    const withFile: NodeCatalog = {
      mobile: { ...spec([]), params: [{ key: 'file_id', label: 'File', kind: 'file', default: '', required: true }] },
      report: spec(['mobile']),
    };
    const at = (file_id: string): PipelineGraph => ({
      nodes: [{ id: 'm', type: 'mobile', position: { x: 0, y: 0 }, params: { file_id } },
        { id: 'r', type: 'report', position: { x: 0, y: 0 }, params: {} }],
      edges: [],
    });
    expect(incompleteNodes(withFile, at(''))).toEqual(['m']);
    expect(incompleteNodes(withFile, at('abc'))).toEqual([]);
  });

  it('says why a connection is refused and what may be added around a step', () => {
    expect(refusal(catalog, graph, 'g', 's')).toBeNull();
    expect(refusal(catalog, graph, 'v2', 'v1')).toMatch(/loop/);
    expect(refusal(catalog, graph, 's', 'v1')).toMatch(/already connected/);
    expect(refusal(catalog, graph, 's', 's')).toMatch(/itself/);
    expect(addableTypes(catalog, graph, 'g')).toEqual(['sast']);
    expect(addableTypes(catalog, graph, 's', 'v1')).toEqual(['verify']);
  });

  it('lays children out to the right', () => {
    const placed = autoLayout(catalog, graph);
    const x = Object.fromEntries(placed.nodes.map((n) => [n.id, n.position.x]));
    expect(x.s).toBeLessThan(x.v1);
    expect(x.v1).toBeLessThan(x.v2);
  });

  it('imports an exported workflow and refuses anything else', () => {
    const imported = parseWorkflow(catalog, JSON.stringify({ name: 'n', graph }));
    expect(imported.graph.edges).toEqual(graph.edges);
    const impossible = { ...graph, edges: [{ source: 'g', target: 'v1' }] };
    for (const text of ['x', '{}', JSON.stringify({ graph: impossible }), '{"graph":{"nodes":[{"id":"a","type":"nope"}],"edges":[]}}']) {
      expect(() => parseWorkflow(catalog, text)).toThrow();
    }
  });
});
