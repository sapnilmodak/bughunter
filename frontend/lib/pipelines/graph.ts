/** Pure helpers of the pipeline editor. The server validates every graph again. */
import type { EditorOptions, NodeCatalog } from '@/lib/api/scan-pipelines';

export interface PipelineNode {
  id: string;
  type: string;
  /** The user's own name for the step. */
  label?: string;
  position: { x: number; y: number };
  params: Record<string, unknown>;
}

export interface PipelineEdge {
  source: string;
  target: string;
}

export interface PipelineGraph {
  nodes: PipelineNode[];
  edges: PipelineEdge[];
}

export function defaultParams(catalog: NodeCatalog, type: string): Record<string, unknown> {
  return Object.fromEntries((catalog[type]?.params ?? []).map((p) => [p.key, p.default]));
}

export function nextNodeId(type: string, taken: Iterable<string>): string {
  const used = new Set(taken);
  let n = 1;
  while (used.has(`${type}-${n}`)) n += 1;
  return `${type}-${n}`;
}

/** Whether `source -> target` is allowed: compatible types, not a duplicate and no loop. */
export function canConnect(catalog: NodeCatalog, graph: PipelineGraph, source: string, target: string): boolean {
  const types = new Map(graph.nodes.map((n) => [n.id, n.type]));
  const from = types.get(source);
  const to = types.get(target);
  if (!from || !to || source === target || !catalog[to]?.accepts.includes(from)) return false;
  if (graph.edges.some((e) => e.source === source && e.target === target)) return false;
  const seen = new Set<string>();
  const stack = [target];
  while (stack.length) {
    const current = stack.pop() as string;
    if (current === source) return false;
    if (seen.has(current)) continue;
    seen.add(current);
    graph.edges.filter((e) => e.source === current).forEach((e) => stack.push(e.target));
  }
  return true;
}

/** Why `source -> target` is refused, in words, or null when it is allowed. */
export function refusal(catalog: NodeCatalog, graph: PipelineGraph, source: string, target: string): string | null {
  if (canConnect(catalog, graph, source, target)) return null;
  const types = new Map(graph.nodes.map((n) => [n.id, n.type]));
  const from = types.get(source);
  const to = types.get(target);
  if (!from || !to) return 'One of these steps no longer exists.';
  if (source === target) return 'A step cannot connect to itself.';
  if (from === 'report') return 'Report is the last step: nothing can follow it.';
  if (graph.edges.some((e) => e.source === source && e.target === target)) return 'These steps are already connected.';
  if (!catalog[to]?.accepts.includes(from)) return `${catalog[from]?.label ?? from} cannot feed ${catalog[to]?.label ?? to}.`;
  return 'That connection would make a loop: a step cannot wait for itself.';
}

/** The step types that could be added and wired after `from`, before `to`, or between both. */
export function addableTypes(catalog: NodeCatalog, graph: PipelineGraph, from?: string, to?: string): string[] {
  const types = new Map(graph.nodes.map((n) => [n.id, n.type]));
  return Object.keys(catalog).filter((type) =>
    (!from || catalog[type].accepts.includes(types.get(from) ?? ''))
    && (!to || (catalog[types.get(to) ?? '']?.accepts.includes(type) ?? false)));
}

export const NODE_WIDTH = 300;
export const NODE_HEIGHT = 190;
export const COLUMN_GAP = 96;

export const acceptsInput = (catalog: NodeCatalog, type: string) => (catalog[type]?.accepts.length ?? 0) > 0;
export const hasOutput = (type: string) => type !== 'report';

/** One line describing how a step is set up, and whether something required is still missing. */
export function summarize(
  catalog: NodeCatalog, type: string, params: Record<string, unknown>, options: EditorOptions,
): { text: string; missing: boolean } {
  const specs = catalog[type]?.params ?? [];
  const unset = specs.find((p) => p.required && !params[p.key]);
  if (unset) return { text: `Set ${unset.label.replace(/ \(.*\)$/, '').toLowerCase()}`, missing: true };
  if (type === 'gate') {
    const limits = ['critical', 'high', 'medium']
      .filter((level) => params[`max_${level}`] !== null && params[`max_${level}`] !== undefined)
      .map((level) => `${level} ≤ ${params[`max_${level}`]}`);
    return { text: limits.join(', ') || 'No limits', missing: false };
  }
  if (type === 'verify') return { text: `Severity ${params.min_severity ?? 'low'} and above`, missing: false };
  const main = specs.find((p) => p.required) ?? specs.find((p) => p.kind === 'select');
  if (!main) {
    const fixed: Record<string, string> = { report: 'Markdown report', sca: 'OSV.dev advisories', secrets: 'Tree and Git history' };
    return { text: fixed[type] ?? 'Default settings', missing: false };
  }
  if (main.kind === 'file') return { text: 'File attached', missing: false };
  const value = String(params[main.key] ?? '');
  if (main.kind === 'text') return { text: `${value.split('\n').filter(Boolean).length} endpoint(s)`, missing: false };
  const label = options[main.source ?? '']?.find((o) => o.value === value)?.label;
  return { text: label ?? value, missing: false };
}

/** Ids of the steps with a required setting still empty. */
export function incompleteNodes(catalog: NodeCatalog, graph: PipelineGraph): string[] {
  return graph.nodes
    .filter((n) => catalog[n.type]?.params.some((p) => p.required && !String(n.params[p.key] ?? '').trim()))
    .map((n) => n.id);
}

/**
 * Left-to-right layout: a node sits one column after its furthest parent. `measured` holds the
 * on-screen node heights.
 */
export function autoLayout(catalog: NodeCatalog, graph: PipelineGraph, measured?: Map<string, number>): PipelineGraph {
  const depth = new Map<string, number>(graph.nodes.map((n) => [n.id, 0]));
  for (let pass = 0; pass < graph.nodes.length; pass += 1) {
    for (const e of graph.edges) {
      depth.set(e.target, Math.max(depth.get(e.target) ?? 0, (depth.get(e.source) ?? 0) + 1));
    }
  }
  const columns = new Map<number, PipelineNode[]>();
  graph.nodes.forEach((n) => {
    const column = depth.get(n.id) ?? 0;
    columns.set(column, [...(columns.get(column) ?? []), n]);
  });
  const GAP = 24;
  const sizeOf = (n: PipelineNode) => measured?.get(n.id) ?? NODE_HEIGHT;
  const heightOf = (list: PipelineNode[]) => list.reduce((sum, n) => sum + sizeOf(n) + GAP, -GAP);
  const tallest = Math.max(0, ...Array.from(columns.values(), heightOf));
  const positions = new Map<string, { x: number; y: number }>();
  columns.forEach((list, column) => {
    let y = Math.round((tallest - heightOf(list)) / 2);
    list.forEach((n) => {
      positions.set(n.id, { x: column * (NODE_WIDTH + COLUMN_GAP), y });
      y += sizeOf(n) + GAP;
    });
  });
  return { ...graph, nodes: graph.nodes.map((n) => ({ ...n, position: positions.get(n.id) ?? n.position })) };
}
type TemplateNode = [id: string, type: string, targets: string[]];

export interface PipelineTemplate {
  key: string;
  name: string;
  hint: string;
  nodes: TemplateNode[];
}

const REPO_CHECKS = ['sast', 'sca', 'secrets', 'cspm', 'container', 'code_audit'];

export const TEMPLATES: PipelineTemplate[] = [
  {
    key: 'recon-sast',
    name: 'Recon → SAST → Verify → Report',
    hint: 'Authorized domain recon, then a source scan of its repository.',
    nodes: [
      ['recon', 'recon', ['sast']],
      ['git', 'git_source', ['sast']],
      ['sast', 'sast', ['verify']],
      ['verify', 'verify', ['report']],
      ['report', 'report', []],
    ],
  },
  {
    key: 'repository',
    name: 'Full repository check',
    hint: 'All six repository scanners, one filter, a quality gate and a report.',
    nodes: [
      ['git', 'git_source', REPO_CHECKS],
      ...REPO_CHECKS.map((type): TemplateNode => [type, type, ['verify']]),
      ['verify', 'verify', ['gate']],
      ['gate', 'gate', ['report']],
      ['report', 'report', []],
    ],
  },
  {
    key: 'application',
    name: 'Web application check',
    hint: 'Recon, attack-surface snapshot and a web scan of an authorized target.',
    nodes: [
      ['recon', 'recon', ['asm']],
      ['asm', 'asm', ['web', 'module']],
      ['web', 'web_scan', ['verify']],
      ['module', 'scanner_module', ['verify']],
      ['verify', 'verify', ['gate']],
      ['gate', 'gate', ['report']],
      ['report', 'report', []],
    ],
  },
  {
    key: 'access',
    name: 'Signed-in access check',
    hint: 'Authenticated DAST and a two-role authorization diff.',
    nodes: [
      ['dast', 'auth_dast', ['verify']],
      ['authz', 'authz_diff', ['verify']],
      ['verify', 'verify', ['gate']],
      ['gate', 'gate', ['report']],
      ['report', 'report', []],
    ],
  },
  {
    key: 'artifact',
    name: 'Mobile app and binary check',
    hint: 'Static analysis of an uploaded APK/IPA and a binary.',
    nodes: [
      ['mobile', 'mobile', ['verify']],
      ['binary', 'binary', ['verify']],
      ['verify', 'verify', ['gate']],
      ['gate', 'gate', ['report']],
      ['report', 'report', []],
    ],
  },
];

export function fromTemplate(catalog: NodeCatalog, template: PipelineTemplate): PipelineGraph {
  return autoLayout(catalog, {
    nodes: template.nodes.map(([id, type]) => ({
      id, type, position: { x: 0, y: 0 }, params: defaultParams(catalog, type),
    })),
    edges: template.nodes.flatMap(([source, , targets]) => targets.map((target) => ({ source, target }))),
  });
}

/** Reads an exported workflow file. Unknown node types and impossible connections are refused. */
export function parseWorkflow(catalog: NodeCatalog, text: string): { name: string; graph: PipelineGraph } {
  const bad = () => new Error('This file is not a pipeline workflow');
  let data: { name?: unknown; graph?: { nodes?: unknown; edges?: unknown } };
  try {
    data = JSON.parse(text);
  } catch {
    throw bad();
  }
  const { nodes, edges } = data?.graph ?? {};
  if (!Array.isArray(nodes) || !Array.isArray(edges)) throw bad();
  const graph: PipelineGraph = { nodes: [], edges: [] };
  for (const n of nodes) {
    if (typeof n?.id !== 'string' || !catalog[n?.type] || graph.nodes.some((x) => x.id === n.id)) throw bad();
    graph.nodes.push({
      id: n.id,
      type: n.type,
      ...(typeof n.label === 'string' && n.label.trim() ? { label: n.label.trim().slice(0, 60) } : {}),
      position: { x: Number(n.position?.x) || 0, y: Number(n.position?.y) || 0 },
      params: { ...defaultParams(catalog, n.type), ...(typeof n.params === 'object' ? n.params : {}) },
    });
  }
  for (const e of edges) {
    if (!canConnect(catalog, graph, e?.source, e?.target)) throw bad();
    graph.edges.push({ source: e.source, target: e.target });
  }
  return { name: typeof data.name === 'string' ? data.name.slice(0, 120) : 'Imported pipeline', graph };
}

/** The module page that shows the record a node created. */
export function recordHref(type: string, id: string): string | null {
  const pages: Record<string, string> = {
    sast: '/sast', sca: '/sca', secrets: '/secrets', cspm: '/cspm', container: '/container',
    code_audit: '/code-audit', web_scan: '/scans', mobile: '/mobile', binary: '/binary-analysis',
    recon: '/recon', asm: '/recon', network_discovery: '/network-discovery',
  };
  if (pages[type]) return `${pages[type]}/${encodeURIComponent(id)}`;
  const lists: Record<string, string> = {
    scanner_module: '/scanner-intelligence', auth_dast: '/scanner-intelligence',
    authz_diff: '/authz-diff', purple_phase: '/purple-team',
  };
  return lists[type] ?? null;
}
