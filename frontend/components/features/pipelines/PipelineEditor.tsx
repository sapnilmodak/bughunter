'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Background, BackgroundVariant, Controls, MiniMap, ReactFlow, ReactFlowProvider, addEdge,
  useEdgesState, useNodesInitialized, useNodesState, useReactFlow, type Connection, type Edge,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import './pipelines.css';
import { Download, LayoutGrid, Maximize2, Minimize2, Play, Plus, Save, Sparkles, Square, Trash2, Upload, Workflow, X } from 'lucide-react';
import { STEP_TEXT, setLang, useI18n } from '@/lib/pipelines/i18n';
import { ErrorBlock, LoadingBlock } from '@/components/admin/AdminKit';
import { scanPipelinesApi, type NodeCatalog } from '@/lib/api/scan-pipelines';
import {
  COLUMN_GAP, NODE_HEIGHT, NODE_WIDTH, TEMPLATES, addableTypes, autoLayout, canConnect, defaultParams, fromTemplate, incompleteNodes,
  nextNodeId, parseWorkflow, refusal, type PipelineGraph,
} from '@/lib/pipelines/graph';
import { replayRange, runAt } from '@/lib/pipelines/guided';
import { blockedTarget } from '@/lib/pipelines/authorize';
import { AuthorizeTarget } from './AuthorizeTarget';
import { BrandBadge } from './Brand';
import { FlowEdge } from './FlowEdge';
import { Guided } from './Guided';
import { Inspector, download } from './Inspector';
import { SetupPanel } from './SetupPanel';
import { EditorContext, NodeIcon, SEVERITY_ORDER, SeverityBar, StageNode, message, toneOf, type Anchor, type FlowNode } from './StageNode';

const NODE_TYPES = { stage: StageNode };
const EDGE_TYPES = { flow: FlowEdge };
const DRAG_TYPE = 'application/x-pipeline-node';
/** The smallest zoom a new pipeline is shown at. */
const READABLE_ZOOM = 0.8;

const toFlow = (graph: PipelineGraph): { nodes: FlowNode[]; edges: Edge[] } => ({
  nodes: graph.nodes.map((n) => ({
    id: n.id, type: 'stage', position: n.position, data: { nodeType: n.type, label: n.label, params: n.params },
  })),
  edges: graph.edges.map((e) => ({ id: `${e.source}>${e.target}`, source: e.source, target: e.target })),
});

const toGraph = (nodes: FlowNode[], edges: Edge[]): PipelineGraph => ({
  nodes: nodes.map((n) => ({
    id: n.id,
    type: n.data.nodeType,
    ...(n.data.label?.trim() ? { label: n.data.label } : {}),
    position: { x: Math.round(n.position.x), y: Math.round(n.position.y) },
    params: n.data.params,
  })),
  edges: edges.map((e) => ({ source: e.source, target: e.target })),
});

export function PipelineEditor() {
  const catalogQuery = useQuery({ queryKey: ['pipeline-node-types'], queryFn: () => scanPipelinesApi.nodeTypes() });
  if (catalogQuery.isLoading) return <LoadingBlock cells={0} rows={4} cols={3} />;
  if (!catalogQuery.data) {
    return <ErrorBlock title="Could not load the pipeline editor" error={message(catalogQuery.error)} onRetry={() => catalogQuery.refetch()} />;
  }
  return <Modes catalog={catalogQuery.data} />;
}

/** Guided mode is the starting point; the canvas is for people who want to design their own pipeline. */
function Modes({ catalog }: { catalog: NodeCatalog }) {
  const [mode, setMode] = useState<'guided' | 'canvas'>('guided');
  const { lang, t } = useI18n();
  const root = useRef<HTMLDivElement>(null);
  // The canvas needs the whole screen: bring it to the top when it is chosen.
  useEffect(() => {
    if (mode === 'canvas') root.current?.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }, [mode]);
  return (
    <div ref={root} className="console-stack pw-root" lang={lang}>
      <div className="pw-switches">
        <div className="pw-tabs" role="tablist" aria-label={t('View')}>
          <button type="button" role="tab" aria-selected={mode === 'guided'} onClick={() => setMode('guided')}><Sparkles aria-hidden /> {t('Easy')}</button>
          <button type="button" role="tab" aria-selected={mode === 'canvas'} onClick={() => setMode('canvas')}><Workflow aria-hidden /> {t('Canvas')}</button>
        </div>
        <div className="pw-tabs" role="group" aria-label={t('Language')}>
          <button type="button" aria-pressed={lang === 'en'} onClick={() => setLang('en')}>EN</button>
          <button type="button" aria-pressed={lang === 'ja'} onClick={() => setLang('ja')} lang="ja">日本語</button>
        </div>
      </div>
      {mode === 'guided' ? <Guided catalog={catalog} /> : (
        <ReactFlowProvider>
          <Editor catalog={catalog} />
        </ReactFlowProvider>
      )}
    </div>
  );
}

/** `link` says what a step picked from the menu is wired to. */
type Menu = { left: number; top: number; at: { x: number; y: number }; link?: { from?: string; to?: string } };

function Editor({ catalog }: { catalog: NodeCatalog }) {
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const [adding, setAdding] = useState(false);
  const flow = useReactFlow<FlowNode, Edge>();
  const canvasRef = useRef<HTMLDivElement>(null);
  const importRef = useRef<HTMLInputElement>(null);
  const list = useQuery({ queryKey: ['pipeline-list'], queryFn: () => scanPipelinesApi.list() });
  const options = useQuery({ queryKey: ['pipeline-options'], queryFn: () => scanPipelinesApi.options() });
  const [pipelineId, setPipelineId] = useState<string | null>(null);
  const [runId, setRunId] = useState<string | null>(null);
  const [name, setName] = useState('New pipeline');
  const [saved, setSaved] = useState('');
  const [nodes, setNodes, onNodesChange] = useNodesState<FlowNode>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);
  const [menu, setMenu] = useState<Menu | null>(null);
  const [full, setFull] = useState(false);
  const [connecting, setConnecting] = useState<string | null>(null);
  const [replay, setReplay] = useState<number | null>(null);
  // Ids listed in the setup panel; null while it is closed.
  const [setup, setSetup] = useState<string[] | null>(null);
  const [importError, setImportError] = useState('');
  const [notice, setNotice] = useState('');
  // Remounts the canvas, and so refits the view, only when another pipeline is loaded.
  const [loadCount, setLoadCount] = useState(0);

  const graph = useMemo(() => toGraph(nodes, edges), [nodes, edges]);
  const dirty = !pipelineId || saved !== JSON.stringify({ name, graph });

  const runs = useQuery({
    queryKey: ['pipeline-runs', pipelineId],
    queryFn: () => scanPipelinesApi.runs(pipelineId as string),
    enabled: Boolean(pipelineId),
    refetchInterval: (q) => (q.state.data?.some((r) => r.status === 'running') ? 3000 : false),
  });
  const run = useQuery({
    queryKey: ['pipeline-run', runId],
    queryFn: () => scanPipelinesApi.run(runId as string),
    enabled: Boolean(runId),
    refetchInterval: (q) => (q.state.data?.status === 'running' ? 1500 : false),
  });
  const running = run.data?.status === 'running';
  const runStatus = run.data?.status;
  // The history list shows each run's status: refresh it as soon as the open run ends.
  useEffect(() => {
    if (runStatus && runStatus !== 'running') queryClient.invalidateQueries({ queryKey: ['pipeline-runs'] });
  }, [runStatus, queryClient]);

  const load = useCallback((next: PipelineGraph, nextName: string, id: string | null) => {
    const loaded = toFlow(next);
    setNodes(loaded.nodes);
    setEdges(loaded.edges);
    setName(nextName);
    setPipelineId(id);
    setRunId(null);
    setReplay(null);
    setSetup(null);
    setMenu(null);
    setImportError('');
    setNotice('');
    setLoadCount((n) => n + 1);
    setSaved(id ? JSON.stringify({ name: nextName, graph: toGraph(loaded.nodes, loaded.edges) }) : '');
  }, [setNodes, setEdges]);

  /** Shows the pipeline at a readable size: all of it when it fits, otherwise from its first step. */
  const frame = useCallback((duration = 0) => {
    const bounds = flow.getNodesBounds(flow.getNodes());
    const width = canvasRef.current?.clientWidth ?? 0;
    const height = canvasRef.current?.clientHeight ?? 0;
    if (bounds.width * READABLE_ZOOM > width - 48) {
      void flow.setViewport({ zoom: READABLE_ZOOM, x: 32 - bounds.x * READABLE_ZOOM, y: height / 2 - (bounds.y + bounds.height / 2) * READABLE_ZOOM }, { duration });
    } else {
      void flow.fitView({ padding: 0.04, minZoom: READABLE_ZOOM, maxZoom: 1, duration });
    }
  }, [flow]);

  // Fit once the loaded nodes have been measured; their size is unknown before that.
  const initialized = useNodesInitialized();
  const fitted = useRef(0);
  useEffect(() => {
    if (!initialized || !nodes.length || fitted.current === loadCount) return;
    fitted.current = loadCount;
    frame();
  }, [initialized, nodes.length, loadCount, frame]);

  // Start from the first template so the canvas is never empty.
  useEffect(() => {
    load(fromTemplate(catalog, TEMPLATES[0]), TEMPLATES[0].name, null);
  }, [catalog, load]);

  const save = useMutation({
    mutationFn: async () => {
      const result = pipelineId
        ? await scanPipelinesApi.update(pipelineId, name, graph)
        : await scanPipelinesApi.create(name, graph);
      setPipelineId(result.pipeline_id);
      setSaved(JSON.stringify({ name, graph }));
      queryClient.invalidateQueries({ queryKey: ['pipeline-list'] });
      return result;
    },
  });
  const start = useMutation({
    mutationFn: async () => {
      const id = dirty ? (await save.mutateAsync()).pipeline_id : (pipelineId as string);
      return scanPipelinesApi.start(id);
    },
    onSuccess: (result) => {
      setReplay(null);
      setRunId(result.run_id);
      queryClient.invalidateQueries({ queryKey: ['pipeline-runs'] });
    },
  });
  const cancel = useMutation({
    mutationFn: (id: string) => scanPipelinesApi.cancel(id),
    onSettled: () => {
      queryClient.invalidateQueries({ queryKey: ['pipeline-run'] });
      queryClient.invalidateQueries({ queryKey: ['pipeline-runs'] });
    },
  });
  const remove = useMutation({
    mutationFn: (id: string) => scanPipelinesApi.remove(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['pipeline-list'] });
      load({ nodes: [], edges: [] }, 'New pipeline', null);
    },
  });
  const resetErrors = () => { save.reset(); start.reset(); remove.reset(); cancel.reset(); setImportError(''); setNotice(''); };

  const canRun = nodes.length > 0 && Boolean(name.trim()) && !running && !start.isPending;
  const incomplete = incompleteNodes(catalog, graph);
  const queue = () => {
    if (!canRun) return;
    resetErrors();
    // Missing settings are asked for here instead of being reported back as an error.
    if (incomplete.length) { setSetup(incomplete); return; }
    setSetup(null);
    start.mutate();
  };
  const saveNow = () => { if (dirty && name.trim() && !save.isPending) { resetErrors(); save.mutate(); } };

  const link = (source: string, target: string) => setEdges((current) =>
    addEdge({ source, target, id: `${source}>${target}`, sourceHandle: null, targetHandle: null }, current));
  const connect = (source: string, target: string) => {
    const reason = refusal(catalog, graph, source, target);
    if (reason) setNotice(reason);
    else { setNotice(''); link(source, target); }
  };
  const addNode = (type: string, position?: { x: number; y: number }, params?: Record<string, unknown>, wire?: Menu['link']) => {
    const bounds = canvasRef.current?.getBoundingClientRect();
    const at = position ?? flow.screenToFlowPosition({
      x: (bounds?.left ?? 0) + (bounds?.width ?? 800) / 2 - 120 + (nodes.length % 5) * 24,
      y: (bounds?.top ?? 0) + (bounds?.height ?? 600) / 2 - 60 + (nodes.length % 5) * 24,
    });
    const id = nextNodeId(type, nodes.map((n) => n.id));
    setNodes((current) => [
      ...current.map((n) => ({ ...n, selected: false })),
      { id, type: 'stage', position: at, selected: true, data: { nodeType: type, params: params ?? defaultParams(catalog, type) } },
    ]);
    if (wire) {
      // Inserting between two steps replaces their direct connection.
      if (wire.from && wire.to) setEdges((current) => current.filter((e) => !(e.source === wire.from && e.target === wire.to)));
      if (wire.from) link(wire.from, id);
      if (wire.to) link(id, wire.to);
    }
    setMenu(null);
    setAdding(false);
  };
  const duplicate =(node: FlowNode) =>
    addNode(node.data.nodeType, { x: node.position.x + 40, y: node.position.y + 40 }, { ...node.data.params });
  const removeNode = (id: string) => {
    setNodes((current) => current.filter((n) => n.id !== id));
    setEdges((current) => current.filter((e) => e.source !== id && e.target !== id));
  };
  const setParam = (id: string, key: string, value: unknown) => setNodes((current) => current.map((n) => (
    n.id === id ? { ...n, data: { ...n.data, params: { ...n.data.params, [key]: value } } } : n
  )));
  const setLabel = (id: string, label: string) => setNodes((current) => current.map((n) => (
    n.id === id ? { ...n, data: { ...n.data, label } } : n
  )));
  const tidy = () => {
    const heights = new Map(flow.getNodes().map((n) => [n.id, n.measured?.height ?? NODE_HEIGHT]));
    const positions = new Map(autoLayout(catalog, graph, heights).nodes.map((n) => [n.id, n.position]));
    setNodes((current) => current.map((n) => ({ ...n, position: positions.get(n.id) ?? n.position })));
    window.setTimeout(() => frame(300), 120);
  };

  // Replay shows recorded states of a finished run; it never starts anything.
  const finished = run.data && run.data.status !== 'running' ? run.data : null;
  const shownRun = finished && replay !== null ? runAt(finished, replay) : run.data;
  // Steps are numbered by the column the layout would put them in: 1 is where work starts.
  const columns = useMemo(() => {
    const xs = autoLayout(catalog, graph).nodes.map((n) => [n.id, n.position.x] as const);
    return new Map(xs.map(([id, x]) => [id, Math.round(x / (NODE_WIDTH + COLUMN_GAP)) + 1]));
  }, [catalog, graph]);
  const shownNodes: FlowNode[] = nodes.map((n) => ({
    ...n,
    data: {
      ...n.data,
      step: columns.get(n.id),
      run: shownRun?.nodes[n.id],
      compatible: connecting && connecting !== n.id ? canConnect(catalog, graph, connecting, n.id) : undefined,
    },
  }));
  const shownEdges: Edge[] = edges.map((e) => {
    const target = shownRun?.nodes[e.target]?.status;
    const from = shownRun?.nodes[e.source];
    // Only what a scanner or filter reported travels on; the gate and the sources report nothing of their own.
    const found = from && !from.detail.verdict
      ? SEVERITY_ORDER.reduce((sum, level) => sum + (from.detail.counts?.[level] ?? 0), 0) : 0;
    return {
      ...e,
      type: 'flow',
      data: {
        flowing: target === 'running', found,
        from: toneOf(nodes.find((n) => n.id === e.source)?.data.nodeType ?? ''),
        to: toneOf(nodes.find((n) => n.id === e.target)?.data.nodeType ?? ''),
      },
      animated: target === 'running',
      className: target === 'completed' ? 'pw-edge-done' : target === 'skipped' || target === 'cancelled' ? 'pw-edge-off' : undefined,
    };
  });
  const selected = shownNodes.filter((n) => n.selected);

  const states = Object.values(run.data?.nodes ?? {});
  const done = states.filter((s) => s.status !== 'pending' && s.status !== 'running').length;

  const showMenu = (anchor: Anchor, wire?: Menu['link'], at?: { x: number; y: number }) => {
    const bounds = canvasRef.current?.getBoundingClientRect();
    if (!bounds) return;
    setMenu({
      left: Math.max(4, Math.min(anchor.clientX - bounds.left, bounds.width - 350)),
      top: Math.max(4, Math.min(anchor.clientY - bounds.top, bounds.height - 450)),
      at: at ?? flow.screenToFlowPosition({ x: anchor.clientX, y: anchor.clientY }),
      link: wire,
    });
  };
  const openMenu = (event: Anchor & { preventDefault: () => void }) => {
    event.preventDefault();
    showMenu(event);
  };

  /** The next free spot to the right of a step, below any steps already there. */
  const spotAfter = (id: string) => {
    const from = nodes.find((n) => n.id === id)?.position ?? { x: 0, y: 0 };
    const spot = { x: from.x + NODE_WIDTH + COLUMN_GAP, y: from.y };
    while (nodes.some((n) => Math.abs(n.position.x - spot.x) < NODE_WIDTH && Math.abs(n.position.y - spot.y) < NODE_HEIGHT + 8)) {
      spot.y += NODE_HEIGHT + 24;
    }
    return spot;
  };
  const context = {
    catalog,
    options: options.data ?? {},
    addAfter: (id: string, anchor: Anchor) => showMenu(anchor, { from: id }, spotAfter(id)),
    insertOn: (source: string, target: string, anchor: Anchor) => showMenu(anchor, { from: source, to: target }, spotAfter(source)),
    removeEdge: (edgeId: string) => setEdges((current) => current.filter((e) => e.id !== edgeId)),
    setParam,
  };

  // Totals of what the scanners reported; gates and filters would count the same items again.
  const totals: Record<string, number> = {};
  Object.values(run.data?.nodes ?? {})
    .filter((n) => !['gate', 'verify', 'report', 'git_source', 'recon', 'asm', 'network_discovery'].includes(n.type))
    .forEach((n) => Object.entries(n.detail.counts ?? {}).forEach(([k, v]) => { totals[k] = (totals[k] ?? 0) + v; }));
  const report = Object.values(run.data?.nodes ?? {}).find((n) => n.type === 'report')?.detail.markdown;

  const onKeyDown = (event: React.KeyboardEvent) => {
    const command = event.ctrlKey || event.metaKey;
    const key = event.key.toLowerCase();
    if (command && key === 'enter') { event.preventDefault(); queue(); }
    else if (command && key === 's') { event.preventDefault(); saveNow(); }
    else if (command && key === 'd') { event.preventDefault(); selected.forEach(duplicate); }
    else if (key === 'escape') { if (menu) setMenu(null); else if (adding) setAdding(false); else setFull(false); }
  };

  const importFile = async (file: File) => {
    resetErrors();
    try {
      if (file.size > 500_000) throw new Error('This file is not a pipeline workflow');
      const workflow = parseWorkflow(catalog, await file.text());
      load(workflow.graph, workflow.name, null);
    } catch (e) {
      setImportError(message(e));
    }
  };

  const open = (value: string) => {
    resetErrors();
    if (value.startsWith('template:')) {
      const template = TEMPLATES.find((t) => `template:${t.key}` === value) as (typeof TEMPLATES)[number];
      load(fromTemplate(catalog, template), template.name, null);
    } else if (value === 'blank') {
      load({ nodes: [], edges: [] }, 'New pipeline', null);
    } else {
      const item = list.data?.find((p) => p.pipeline_id === value);
      if (item) load(item.graph, item.name, item.pipeline_id);
    }
  };

  const failure = importError || (start.error || save.error || remove.error || cancel.error || list.error || run.error
    ? message(start.error || save.error || remove.error || cancel.error || list.error || run.error) : '') || notice;

  return (
    <EditorContext.Provider value={context}>
      <div className="pw" data-full={full} onKeyDown={onKeyDown}>
        <div className="pw-bar">
          <select aria-label="Open pipeline" title={t('Open pipeline')} className="pw-control max-w-[260px]" value={pipelineId ?? ''} onChange={(e) => open(e.target.value)}>
            <option value="" disabled>{t('Unsaved pipeline')}</option>
            <optgroup label={t('Saved')}>
              {(list.data ?? []).map((p) => <option key={p.pipeline_id} value={p.pipeline_id}>{p.name}</option>)}
            </optgroup>
            <optgroup label={t('Templates')}>
              {TEMPLATES.map((item) => <option key={item.key} value={`template:${item.key}`}>{item.name}</option>)}
              <option value="blank">{t('Blank pipeline')}</option>
            </optgroup>
          </select>
          <input aria-label="Pipeline name" title={t('Pipeline name')} className="pw-control w-[240px]" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} />
          {pipelineId && (runs.data?.length ?? 0) > 0 && (
            <select aria-label="Run history" title={t('Run history')} className="pw-control max-w-[240px]" value={runId ?? ''} onChange={(e) => { setReplay(null); setRunId(e.target.value || null); }}>
              <option value="">{t('Run history')} ({runs.data?.length})</option>
              {runs.data?.map((r) => (
                <option key={r.run_id} value={r.run_id}>
                  {new Date(r.created_at * 1000).toLocaleString()} · {t(r.status)}{r.verdict ? ` · ${t(`Gate ${r.verdict}`)}` : ''}
                </option>
              ))}
            </select>
          )}
          <span className="pw-bar-spacer" />
          <button type="button" className="pw-btn" aria-label="Auto layout" disabled={!nodes.length} onClick={tidy}><LayoutGrid aria-hidden /> {t('Tidy')}</button>
          <button type="button" className="pw-btn" aria-label="Import workflow" onClick={() => importRef.current?.click()}><Upload aria-hidden /> {t('Import')}</button>
          <button
            type="button" className="pw-btn" aria-label="Export workflow" disabled={!nodes.length}
            onClick={() => download('pipeline.json', JSON.stringify({ name, graph }, null, 2), 'application/json')}
          >
            <Download aria-hidden /> {t('Export')}
          </button>
          <button type="button" className="pw-btn" data-icon="true" title={t(full ? 'Exit full screen' : 'Full screen')} aria-label={full ? 'Exit full screen' : 'Full screen'} onClick={() => setFull((v) => !v)}>
            {full ? <Minimize2 aria-hidden /> : <Maximize2 aria-hidden />}
          </button>
          {pipelineId && (
            <button
              type="button" className="pw-btn" data-icon="true" title={t('Delete')} aria-label="Delete pipeline" disabled={remove.isPending}
              onClick={() => { if (window.confirm(t('Delete this pipeline and its run history? Scan records are kept.'))) { resetErrors(); remove.mutate(pipelineId); } }}
            >
              <Trash2 aria-hidden />
            </button>
          )}
          <button type="button" className="pw-btn" disabled={!dirty || !name.trim() || save.isPending} onClick={saveNow}><Save aria-hidden /> {t('Save')}</button>
          {running && runId ? (
            <button type="button" className="pw-btn pw-go" data-tone="danger" disabled={cancel.isPending} onClick={() => { resetErrors(); cancel.mutate(runId); }}>
              <Square aria-hidden /> {t('Cancel run')}
            </button>
          ) : (
            <button type="button" className="pw-btn pw-go" data-tone="primary" disabled={!canRun} onClick={queue}>
              <Play aria-hidden /> {t(dirty ? 'Save and run' : 'Run')}
            </button>
          )}
          <input
            ref={importRef} type="file" accept=".json,application/json" className="hidden" aria-label="Import workflow file"
            onChange={(e) => { const f = e.target.files?.[0]; if (f) void importFile(f); e.target.value = ''; }}
          />
        </div>

        {failure && (
          <div className="pw-alert" role="alert">
            <span>{failure}</span>
            <button type="button" onClick={resetErrors} aria-label="Dismiss message">{t('Dismiss')}</button>
          </div>
        )}
        {blockedTarget(failure) && (
          <div className="pw-section">
            <AuthorizeTarget key={blockedTarget(failure)} target={blockedTarget(failure) as string} />
          </div>
        )}
        {run.data && (
          <div className="pw-status" role="status">
            <span className="pw-state" data-status={run.data.status}>{t(run.data.status)}</span>
            <span className="pw-meter" aria-hidden><span style={{ width: `${states.length ? (100 * done) / states.length : 0}%` }} /></span>
            <span>{t('{done} of {total} steps', { done, total: states.length })}</span>
            {run.data.verdict && <span className="pw-verdict" data-verdict={run.data.verdict}>{t(`Gate ${run.data.verdict}`)}</span>}
            {finished && (
              <>
                <span className="ml-auto">{t('Replay')}</span>
                <input
                  type="range" className="pw-replay" aria-label="Replay this run" step={0.1}
                  min={replayRange(finished)[0]} max={replayRange(finished)[1]} value={replay ?? replayRange(finished)[1]}
                  onChange={(e) => setReplay(Number(e.target.value))}
                />
                {replay !== null && <button type="button" className="pw-btn" onClick={() => setReplay(null)}>{t('Show result')}</button>}
              </>
            )}
          </div>
        )}

        {setup && (
          <SetupPanel
            catalog={catalog} options={options.data ?? {}} nodes={nodes.filter((n) => setup.includes(n.id))}
            ready={canRun && incomplete.length === 0} onParam={setParam} onRemove={removeNode} onRun={queue} onClose={() => setSetup(null)}
          />
        )}

        <div className="pw-main" data-side-open={selected.length === 1}>
          <div
            ref={canvasRef} data-testid="pipeline-canvas" className={`pw-canvas${connecting ? ' pw-connecting' : ''}`}
            onDoubleClick={(e) => { if ((e.target as HTMLElement).classList.contains('react-flow__pane')) openMenu(e); }}
            onDragOver={(e) => { if (e.dataTransfer.types.includes(DRAG_TYPE)) e.preventDefault(); }}
            onDrop={(e) => {
              const type = e.dataTransfer.getData(DRAG_TYPE);
              if (!catalog[type]) return;
              e.preventDefault();
              addNode(type, flow.screenToFlowPosition({ x: e.clientX, y: e.clientY }));
            }}
          >
            <ReactFlow<FlowNode, Edge>
              key={loadCount}
              nodes={shownNodes}
              edges={shownEdges}
              nodeTypes={NODE_TYPES}
              edgeTypes={EDGE_TYPES}
              onConnectStart={(_, p) => setConnecting(p.handleType === 'source' ? p.nodeId : null)}
              onConnectEnd={(event, state) => {
                setConnecting(null);
                if (state.isValid || !state.fromNode) return;
                const point = 'changedTouches' in event ? event.changedTouches[0] : event;
                const under = document.elementFromPoint(point.clientX, point.clientY);
                const other = under?.closest('.react-flow__node')?.getAttribute('data-id');
                const fromOutput = state.fromHandle?.type === 'source';
                const start = state.fromNode.id;
                if (other && other !== start) {
                  // Dropped anywhere on a step, not just on its small port.
                  if (fromOutput) connect(start, other); else connect(other, start);
                } else if (!other && under?.closest('.react-flow__pane')) {
                  // Dropped on empty canvas: choose the step to create there, already connected.
                  // Deferred, so the pane click that ends the drag does not close the menu.
                  const anchor = { clientX: point.clientX, clientY: point.clientY };
                  window.setTimeout(() => showMenu(anchor, fromOutput ? { from: start } : { to: start }), 0);
                }
              }}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onPaneClick={() => { setMenu(null); setAdding(false); }}
              onPaneContextMenu={(e) => openMenu(e as React.MouseEvent)}
              isValidConnection={(c) => canConnect(catalog, graph, c.source ?? '', c.target ?? '')}
              onConnect={(c: Connection) => connect(c.source, c.target)}
              deleteKeyCode={['Backspace', 'Delete']}
              zoomOnDoubleClick={false}
              snapToGrid
              snapGrid={[8, 8]}
              minZoom={0.2}
              proOptions={{ hideAttribution: false }}
            >
              <Background variant={BackgroundVariant.Dots} gap={24} size={1.4} color="var(--border-strong)" />
              <Controls showInteractive={false} />
              {nodes.length > 8 && <MiniMap pannable zoomable nodeColor="var(--muted)" style={{ width: 160, height: 100 }} />}
            </ReactFlow>
            {selected.length === 0 && <BrandBadge />}
            {!adding && (
              <button type="button" className="pw-fab" onClick={() => { setMenu(null); setAdding(true); }}><Plus aria-hidden /> {t('Add step')}</button>
            )}
            {adding && <Library catalog={catalog} onAdd={(type) => addNode(type)} onClose={() => setAdding(false)} />}
            {!nodes.length && <div className="pw-empty">{t('Press "Add step" to begin.')}</div>}
            {run.data && run.data.status !== 'running' && replay === null && selected.length === 0 && (
              <div className="pw-result" data-verdict={run.data.verdict ?? 'inconclusive'}>
                <div className="pw-result-head">
                  <strong>{run.data.verdict ? t(`Gate ${run.data.verdict}`) : t(run.data.status)}</strong>
                  <span>{t('Duration')}: {Math.max(0, Math.round(run.data.updated_at - run.data.created_at))}s</span>
                </div>
                {Object.values(totals).some(Boolean) ? <SeverityBar counts={totals} /> : <span>{t('Nothing was reported.')}</span>}
                {run.data.error && <span>{run.data.error}</span>}
                {report && <button type="button" className="pw-btn" onClick={() => download('pipeline-report.md', report, 'text/markdown')}><Download aria-hidden /> {t('Download report')}</button>}
              </div>
            )}
            {menu && (
              <AddNodeMenu
                catalog={catalog} menu={menu}
                allowed={menu.link ? addableTypes(catalog, graph, menu.link.from, menu.link.to) : undefined}
                onPick={(type) => addNode(type, menu.at, undefined, menu.link)}
              />
            )}
          </div>
          {selected.length === 1 && (
            <aside className="pw-side" data-side="right" aria-label="Properties">
              <button
                type="button" className="pw-btn pw-side-close" data-icon="true" aria-label="Close settings" title={t('Close')}
                onClick={() => setNodes((current) => current.map((n) => ({ ...n, selected: false })))}
              >
                <X aria-hidden />
              </button>
              <Inspector
                catalog={catalog} options={options.data ?? {}} node={selected[0]}
                run={run.data ?? null} onParam={setParam} onLabel={setLabel} onDuplicate={duplicate} onRemove={removeNode}
              />
            </aside>
          )}
        </div>
      </div>
    </EditorContext.Provider>
  );
}

/** Steps whose plain name, technical name or group matches what was typed, in either language. */
const matching = (catalog: NodeCatalog, query: string, allowed?: string[], t: (text: string) => string = (x) => x) =>
  Object.entries(catalog).filter(([type, d]) => (!allowed || allowed.includes(type))
    && `${d.label} ${d.group} ${type} ${STEP_TEXT[type]?.name ?? ''} ${t(STEP_TEXT[type]?.name ?? '')} ${t(d.group)}`
      .toLowerCase().includes(query.trim().toLowerCase()));

function NodeList({ catalog, query, onPick, draggable, allowed }: { catalog: NodeCatalog; query: string; onPick: (type: string) => void; draggable?: boolean; allowed?: string[] }) {
  const { t } = useI18n();
  const matches = matching(catalog, query, allowed, t);
  const groups = Array.from(new Set(matches.map(([, d]) => d.group)));
  return (
    <>
      {groups.map((group) => (
        <div key={group} className="mb-3">
          <p className="pw-label">{t(group)}</p>
          {matches.filter(([, d]) => d.group === group).map(([type, d]) => (
            <button
              key={type} type="button" className="pw-item" data-tone={toneOf(type)} title={d.description} aria-label={d.label} onClick={() => onPick(type)}
              draggable={draggable} onDragStart={(e) => e.dataTransfer.setData(DRAG_TYPE, type)}
            >
              <span className="pw-node-icon"><NodeIcon type={type} /></span>
              <span className="min-w-0">
                <strong>{t(STEP_TEXT[type]?.name ?? d.label)}</strong>
                <small>{STEP_TEXT[type] ? t(STEP_TEXT[type].does) : d.description}</small>
              </span>
            </button>
          ))}
        </div>
      ))}
      {!matches.length && <p className="pw-help">{t('No step matches.')}</p>}
    </>
  );
}

function Library({ catalog, onAdd, onClose }: { catalog: NodeCatalog; onAdd: (type: string) => void; onClose: () => void }) {
  const { t } = useI18n();
  const [query, setQuery] = useState('');
  return (
    <aside className="pw-drawer nowheel" aria-label="Step library">
      <div className="pw-drawer-head">
        <input autoFocus className="pw-control" placeholder={t('Search steps')} aria-label="Search steps" value={query} onChange={(e) => setQuery(e.target.value)} />
        <button type="button" className="pw-btn" data-icon="true" aria-label="Close step library" title={t('Close')} onClick={onClose}><X aria-hidden /></button>
      </div>
      <div className="pw-drawer-list">
        <NodeList catalog={catalog} query={query} onPick={onAdd} draggable />
      </div>
    </aside>
  );
}

function AddNodeMenu({ catalog, menu, onPick, allowed }: { catalog: NodeCatalog; menu: Menu; onPick: (type: string) => void; allowed?: string[] }) {
  const { t } = useI18n();
  const [query, setQuery] = useState('');
  return (
    <div className="pw-menu nowheel" style={{ left: menu.left, top: menu.top }} role="dialog" aria-label="Add node">
      <input
        autoFocus className="pw-control" placeholder={t('Search steps')} aria-label="Search nodes" value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key !== 'Enter') return;
          const first = matching(catalog, query, allowed, t)[0];
          if (first) onPick(first[0]);
        }}
      />
      <div className="pw-menu-list"><NodeList catalog={catalog} query={query} onPick={onPick} allowed={allowed} /></div>
    </div>
  );
}
