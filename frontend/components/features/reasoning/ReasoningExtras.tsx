'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Camera, ListChecks, Search, Sparkles, Wrench } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { REASONING_PERMISSIONS as P, RS_TOOLS, reasoningApi, RsAiStatus, RsDraftResult, RsGraphSnapshot, RsInvestigation, RsTask } from '@/lib/api/reasoning';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Drawer, Empty, ErrorBox, KV, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { Pill, StatTile } from '@/components/console';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const errMsg = (e: unknown) => (e as any)?.response?.data?.detail || (e as Error)?.message || 'request failed';
const useToast = () => useUIStore((s) => s.addToast);
const Need = ({ perm }: { perm: string }) => <p className="mb-2 text-xs text-text-secondary">Requires the {perm} permission.</p>;
const BTN = 'rounded border border-neon-cyan/50 px-3 py-1.5 text-sm text-neon-cyan disabled:opacity-40';
const GHOST = 'rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40';
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1';
const PATH_TONE: Record<string, string> = { VALIDATED: 'text-emerald-300 border-emerald-400/40', CONDITIONAL: 'text-amber-300 border-amber-400/40', NEEDS_EVIDENCE: 'text-orange-300 border-orange-400/40', INVALIDATED: 'text-red-300 border-red-400/40' };
const TASK_TONE: Record<string, string> = { completed: 'text-emerald-300 border-emerald-400/40', running: 'text-cyan-300 border-cyan-400/40', queued: 'text-amber-300 border-amber-400/40', failed: 'text-red-300 border-red-400/40', dead: 'text-red-300 border-red-400/40', cancelled: 'text-slate-300 border-slate-400/40' };
const ACTIVE = new Set(['queued', 'running']);

/** Header chip for the AI gateway state (GET /reasoning/ai/status). */
export function AiStatusPill({ ws }: { ws: string }) {
  const q = useQuery({ queryKey: ['rs', ws, 'ai-status'], queryFn: () => reasoningApi.aiStatus(ws), staleTime: 60_000, retry: false });
  if (q.isLoading) return <span className="text-xs text-text-secondary">Checking AI assistant...</span>;
  if (q.error || !q.data) return <Pill>AI status unavailable</Pill>;
  const s: RsAiStatus = q.data;
  return <span title={s.reason ?? `${s.provider ?? ''} ${s.model ?? ''}`}><Pill tone={s.ready ? 'live' : 'warn'} dot>{s.ready ? `AI ready${s.model ? ` (${s.model})` : ''}` : s.enabled ? 'AI enabled, unreachable' : 'AI disabled'}</Pill></span>;
}

/* -------------------------------------------------------------------------------- Investigate */
export function Investigate({ ws, analysisId, setAnalysisId }: { ws: string; analysisId: string | null; setAnalysisId: (id: string) => void }) {
  const toast = useToast();
  const perm = usePermissions();
  const qc = useQueryClient();
  const [snap, setSnap] = useState<RsGraphSnapshot | null>(null);
  const [top, setTop] = useState(3);
  const [report, setReport] = useState<RsInvestigation | null>(null);
  const list = useQuery({ queryKey: ['rs', ws, 'analyses'], queryFn: () => reasoningApi.analyses(ws) });
  const id = analysisId || list.data?.items?.[0]?.analysis_id || null;
  const aiStatus = useQuery({ queryKey: ['rs', ws, 'ai-status'], queryFn: () => reasoningApi.aiStatus(ws), staleTime: 60_000, retry: false });

  const mkSnap = useMutation({
    mutationFn: () => reasoningApi.graphSnapshot(ws),
    onSuccess: (r) => { setSnap(r); toast(r.reused ? 'An identical snapshot already existed and was reused' : 'Graph snapshot stored', 'success'); qc.invalidateQueries({ queryKey: ['rs', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const inv = useMutation({
    mutationFn: () => reasoningApi.investigate(ws, id as string, top),
    onSuccess: setReport,
    onError: (e) => toast(errMsg(e), 'error'),
  });

  return (
    <div className="space-y-4">
      <GlassCard>
        <div className="mb-1 flex flex-wrap items-center gap-2"><Camera className="h-4 w-4 text-text-secondary" aria-hidden /><h2 className="font-heading text-text-primary">Graph snapshot</h2></div>
        {!perm.has(P.analyze) && <Need perm={P.analyze} />}
        <p className="mb-3 text-xs text-text-secondary">Freezes the current assets, relationships, findings, evidence and identity data into a content-addressed graph without running an analysis. Taking a snapshot of unchanged data returns the existing one (marked reused). Use the id to pin an analysis to a known state. The API does not list snapshots, so only the one created in this session is shown.</p>
        <button type="button" disabled={!perm.has(P.analyze) || mkSnap.isPending} onClick={() => mkSnap.mutate()} className={BTN}>{mkSnap.isPending ? 'Snapshotting...' : 'Create graph snapshot'}</button>
        {mkSnap.error && <p role="alert" className="mt-2 text-xs text-red-300">{errMsg(mkSnap.error)}</p>}
        {snap && (
          <div className="mt-4 space-y-3">
            <div className="flex flex-wrap items-center gap-2 text-sm"><code className="break-all">{snap.graph_id}</code><Badge tone={snap.reused ? 'text-amber-300 border-amber-400/40' : 'text-emerald-300 border-emerald-400/40'}>{snap.reused ? 'reused existing' : 'new snapshot'}</Badge>
              <button type="button" className={GHOST} onClick={() => { try { void navigator.clipboard.writeText(snap.graph_id); toast('Snapshot id copied', 'success'); } catch { toast('Copy failed', 'error'); } }}>Copy id</button></div>
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-4">{Object.entries(snap.counts).map(([k, v]) => <StatTile key={k} label={k.replace(/_/g, ' ')} value={typeof v === 'number' ? v : String(v)} tone="blue" />)}</div>
            {snap.truncated.length > 0 && <p className="text-xs text-amber-300">Graph hit size limits: {snap.truncated.join(', ')}. Paths through omitted parts cannot be found.</p>}
          </div>)}
      </GlassCard>

      <GlassCard>
        <div className="mb-1 flex flex-wrap items-center gap-2"><Search className="h-4 w-4 text-text-secondary" aria-hidden /><h2 className="font-heading text-text-primary">Investigate an analysis</h2><AiStatusPill ws={ws} /></div>
        <p className="mb-3 text-xs text-text-secondary">Runs a fixed sequence of audited tool calls (list the top paths, read each one, build a remediation plan if you may analyse) and returns a structured, evidence-linked report. No model decides what runs{aiStatus.data && !aiStatus.data.ready ? ', and none is needed' : ''}. Every call is written to the tool audit log.</p>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !id ? <Empty>Run an analysis first (Analyses tab).</Empty> : (
          <div className="flex flex-wrap items-end gap-3 text-sm">
            <label className="text-text-secondary">Analysis
              <select aria-label="Analysis to investigate" value={id} onChange={(e) => { setAnalysisId(e.target.value); setReport(null); }} className={`ml-2 ${FIELD}`}>{(list.data?.items ?? []).map((a) => <option key={a.analysis_id} value={a.analysis_id}>{fmt(a.created_at)} ({a.summary.paths} paths)</option>)}</select>
            </label>
            <label className="text-text-secondary">Top paths
              <input aria-label="Number of paths" type="number" min={1} max={10} value={top} onChange={(e) => setTop(Math.max(1, Math.min(10, Number(e.target.value) || 1)))} className={`ml-2 w-16 ${FIELD}`} />
            </label>
            <button type="button" disabled={inv.isPending} onClick={() => inv.mutate()} className={BTN}>{inv.isPending ? 'Investigating...' : 'Investigate'}</button>
          </div>)}
        {inv.error && <p role="alert" className="mt-2 text-xs text-red-300">{errMsg(inv.error)}</p>}
        {report && (
          <div className="mt-4 space-y-3 text-sm">
            <div className="flex flex-wrap items-center gap-2 text-xs text-text-secondary"><span>Run <code>{report.run_id.slice(0, 8)}</code></span><span>{report.findings.length} of {report.total_paths} path(s) examined</span></div>
            {report.findings.length === 0 ? <Empty>The analysis has no stored paths to investigate.</Empty> : (
              <ul className="space-y-3">{report.findings.map((f) => (
                <li key={f.path_id} className="rounded border border-veil/15 p-3">
                  <div className="flex flex-wrap items-center gap-2"><Badge tone={SEV[f.priority]}>{f.priority} {f.score}</Badge><Badge tone={PATH_TONE[f.status]}>{f.status.replace('_', ' ').toLowerCase()}</Badge>
                    {f.weakest_evidence && <span className="text-xs text-text-secondary">weakest evidence: <StatusBadge value={f.weakest_evidence} /></span>}</div>
                  <p className="mt-1">{f.objective}</p>
                  {f.open_questions.length > 0 ? <div className="mt-2"><p className="text-xs text-text-secondary">Open questions</p><ul className="list-disc pl-5 text-xs">{f.open_questions.map((q, i) => <li key={i}>{q}</li>)}</ul></div> : <p className="mt-1 text-xs text-text-secondary">No unknown or conditional prerequisites.</p>}
                </li>))}</ul>)}
            {report.remediation ? (
              <div><h3 className="font-heading text-text-primary">Suggested remediation</h3>
                {report.remediation.simulation && <p className="text-xs text-text-secondary">Simulation: {report.remediation.simulation.paths_before} path(s) before, {report.remediation.simulation.paths_after} after.</p>}
                <ol className="mt-1 list-decimal space-y-1 pl-5 text-xs">{report.remediation.actions.map((a, i) => <li key={i}>{a.description} <span className="text-text-secondary">(covers {a.paths_covered.length})</span></li>)}</ol></div>
            ) : <p className="text-xs text-text-secondary">A remediation plan is only included for users with the {P.analyze} permission.</p>}
            <p className="text-xs text-text-secondary">{report.note}</p>
          </div>)}
      </GlassCard>

      <ToolConsole ws={ws} analysisId={id} />
    </div>
  );
}

function ToolConsole({ ws, analysisId }: { ws: string; analysisId: string | null }) {
  const toast = useToast();
  const perm = usePermissions();
  const [tool, setTool] = useState(RS_TOOLS[0].tool);
  const spec = RS_TOOLS.find((t) => t.tool === tool) ?? RS_TOOLS[0];
  const template = (s: typeof spec) => JSON.stringify(Object.fromEntries(Object.entries(s.args).map(([k, t]) => [k, k === 'analysis_id' ? (analysisId ?? '') : t === 'list' ? [] : t === 'int?' ? 10 : ''])), null, 2);
  const [args, setArgs] = useState(template(spec));
  useEffect(() => { setArgs(template(RS_TOOLS.find((t) => t.tool === tool) ?? RS_TOOLS[0])); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [tool, analysisId]);
  const run = useMutation({
    mutationFn: () => { let a: Record<string, any>; try { a = JSON.parse(args || '{}'); } catch { throw new SyntaxError('Arguments must be valid JSON'); } return reasoningApi.toolCall(ws, tool, a); },
    onError: (e) => toast(e instanceof SyntaxError ? e.message : errMsg(e), 'error'),
  });
  const allowed = perm.has(spec.permission);
  return (
    <GlassCard>
      <div className="mb-1 flex flex-wrap items-center gap-2"><Wrench className="h-4 w-4 text-text-secondary" aria-hidden /><h2 className="font-heading text-text-primary">Audited tool console</h2></div>
      <p className="mb-3 text-xs text-text-secondary">The same fixed tool contract an assistant is limited to. Arguments are validated, permissions are enforced per tool, and every call (including refused ones) is logged. Nothing here can run anything outside this list.</p>
      <div className="flex flex-wrap items-center gap-3 text-sm">
        <label className="text-text-secondary">Tool
          <select aria-label="Tool" value={tool} onChange={(e) => { setTool(e.target.value); run.reset(); }} className={`ml-2 ${FIELD}`}>{RS_TOOLS.map((t) => <option key={t.tool} value={t.tool}>{t.tool}</option>)}</select>
        </label>
        <span className="text-xs text-text-secondary">{spec.doc}</span><Badge>{spec.permission}</Badge>
      </div>
      {!allowed && <p className="mt-2 text-xs text-amber-300">Your account lacks {spec.permission}; the server will refuse this call.</p>}
      <textarea aria-label="Tool arguments (JSON)" value={args} onChange={(e) => setArgs(e.target.value)} rows={Math.max(3, args.split('\n').length)} className="mt-3 w-full rounded border border-veil/15 bg-transparent p-2 font-mono text-xs" />
      <button type="button" disabled={run.isPending} onClick={() => run.mutate()} className={`mt-2 ${BTN}`}>{run.isPending ? 'Calling...' : 'Call tool'}</button>
      {run.error && !(run.error instanceof SyntaxError) && <p role="alert" className="mt-2 text-xs text-red-300">{errMsg(run.error)}</p>}
      {run.data !== undefined && <pre className="mt-3 max-h-96 overflow-auto rounded border border-veil/15 p-3 text-xs">{JSON.stringify(run.data, null, 2)}</pre>}
    </GlassCard>
  );
}

/* -------------------------------------------------------------------------------- Tasks */
export function Tasks({ ws, onOpenAnalysis }: { ws: string; onOpenAnalysis: (id: string) => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const perm = usePermissions();
  const [status, setStatus] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ['rs', ws, 'tasks', status], queryFn: () => reasoningApi.tasks(ws, { status: status || undefined, limit: 50 }),
    refetchInterval: (query: any) => (query?.state?.data?.items?.some((t: RsTask) => ACTIVE.has(t.status)) ? 3000 : false),
  });
  const cancel = useMutation({ mutationFn: (id: string) => reasoningApi.cancelTask(ws, id), onSuccess: () => { toast('Cancellation requested', 'success'); qc.invalidateQueries({ queryKey: ['rs', ws, 'tasks'] }); }, onError: (e) => toast(errMsg(e), 'error') });
  return (
    <GlassCard>
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h2 className="flex items-center gap-2 font-heading text-text-primary"><ListChecks className="h-4 w-4 text-text-secondary" aria-hidden />Background tasks</h2>
        <label className="ml-auto text-sm text-text-secondary">Status
          <select aria-label="Task status filter" value={status} onChange={(e) => setStatus(e.target.value)} className={`ml-2 ${FIELD}`}><option value="">all</option>{['queued', 'running', 'completed', 'failed', 'cancelled', 'dead'].map((s) => <option key={s}>{s}</option>)}</select>
        </label>
        <button type="button" className={GHOST} onClick={() => q.refetch()}>Refresh</button>
      </div>
      <p className="mb-3 text-xs text-text-secondary">Long analyses, simulations and plans can run in the background (tick that option on the Analyses tab). A workspace may have a limited number of active tasks. Only cooperative tasks can be cancelled.</p>
      {!perm.has(P.analyze) && <Need perm={P.analyze} />}
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : !q.data?.items.length ? <Empty>No background tasks{status ? ` with status ${status}` : ''}.</Empty> : (
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Kind</th><th>Status</th><th>Stage</th><th>Started</th><th>By</th><th /></tr></thead>
          <tbody>{q.data.items.map((t) => (
            <tr key={t.task_id} className="cursor-pointer border-t border-veil/10 hover:bg-veil/5" onClick={() => setOpen(t.task_id)}>
              <td><code>{t.kind}</code></td><td><Badge tone={TASK_TONE[t.status]}>{t.status}{t.cancel_requested && ACTIVE.has(t.status) ? ' (cancelling)' : ''}</Badge></td>
              <td className="text-xs text-text-secondary">{String(t.progress?.stage ?? '-')}</td><td className="text-xs">{fmt(t.started_at ?? t.created_at)}</td><td className="text-xs">{t.created_by}</td>
              <td onClick={(e) => e.stopPropagation()}>{ACTIVE.has(t.status) && <button type="button" disabled={!perm.has(P.analyze) || cancel.isPending} onClick={() => cancel.mutate(t.task_id)} className={GHOST}>Cancel</button>}</td>
            </tr>))}</tbody></table></div>)}
      {open && <TaskDrawer ws={ws} id={open} onClose={() => setOpen(null)} onOpenAnalysis={onOpenAnalysis} />}
    </GlassCard>
  );
}

function TaskDrawer({ ws, id, onClose, onOpenAnalysis }: { ws: string; id: string; onClose: () => void; onOpenAnalysis: (id: string) => void }) {
  const q = useQuery({ queryKey: ['rs', ws, 'task', id], queryFn: () => reasoningApi.task(ws, id), refetchInterval: (query: any) => (ACTIVE.has(query?.state?.data?.status) ? 2000 : false) });
  const t = q.data;
  const aid = t?.result && typeof t.result.analysis_id === 'string' ? (t.result.analysis_id as string) : null;
  return (
    <Drawer title="Task" onClose={onClose}>
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : t && (
        <div className="space-y-3 text-sm">
          <dl>
            <KV label="Task id"><code className="break-all">{t.task_id}</code></KV><KV label="Kind">{t.kind}</KV><KV label="Status"><Badge tone={TASK_TONE[t.status]}>{t.status}</Badge></KV>
            <KV label="Attempts">{t.attempts} of {t.max_attempts}</KV><KV label="Created">{fmt(t.created_at)} by {t.created_by}</KV><KV label="Started">{fmt(t.started_at)}</KV><KV label="Completed">{fmt(t.completed_at)}</KV>
          </dl>
          {t.error && <p role="alert" className="rounded border border-red-400/30 p-2 text-xs text-red-300">{t.error}</p>}
          {aid && <button type="button" className={BTN} onClick={() => { onOpenAnalysis(aid); onClose(); }}>Open the resulting analysis</button>}
          <h3 className="font-heading text-text-primary">Progress</h3><pre className="overflow-auto rounded border border-veil/15 p-2 text-xs">{JSON.stringify(t.progress, null, 2)}</pre>
          <h3 className="font-heading text-text-primary">Parameters</h3><pre className="overflow-auto rounded border border-veil/15 p-2 text-xs">{JSON.stringify(t.params, null, 2)}</pre>
          {t.result && <><h3 className="font-heading text-text-primary">Result</h3><pre className="max-h-80 overflow-auto rounded border border-veil/15 p-2 text-xs">{JSON.stringify(t.result, null, 2)}</pre></>}
        </div>)}
    </Drawer>
  );
}

/* -------------------------------------------------------------------------------- AI rule drafting */
export function DraftRulePanel({ ws, onDone }: { ws: string; onDone: () => void }) {
  const toast = useToast();
  const perm = usePermissions();
  const [text, setText] = useState('');
  const [res, setRes] = useState<RsDraftResult | null>(null);
  const draft = useMutation({ mutationFn: () => reasoningApi.draftRule(ws, text), onSuccess: (r) => { setRes(r); if (r.accepted) { toast('AI draft stored as a draft rule', 'success'); onDone(); } }, onError: (e) => toast(errMsg(e), 'error') });
  return (
    <GlassCard>
      <div className="mb-1 flex flex-wrap items-center gap-2"><Sparkles className="h-4 w-4 text-text-secondary" aria-hidden /><h2 className="font-heading text-text-primary">Draft a rule with AI</h2><AiStatusPill ws={ws} /></div>
      <p className="mb-2 text-xs text-text-secondary">Describe the technique in plain words. The model proposes one rule, which must pass the strict rule schema; if it does it is stored as a DRAFT only and cannot be used until a human reviewer approves it.</p>
      {!perm.has(P.analyze) && <Need perm={P.analyze} />}
      <textarea aria-label="Rule description" maxLength={1500} rows={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="e.g. A writable service account key lets an attacker impersonate that account and reach its projects" className="w-full rounded border border-veil/15 bg-transparent p-2 text-sm" />
      <div className="mt-2 flex items-center gap-3"><button type="button" disabled={!perm.has(P.analyze) || !text.trim() || draft.isPending} onClick={() => draft.mutate()} className={BTN}>{draft.isPending ? 'Drafting...' : 'Draft rule'}</button><span className="text-xs text-text-secondary">{text.length}/1500</span></div>
      {res && (
        <div className="mt-3 rounded border border-amber-400/30 p-3 text-sm">
          <div className="flex flex-wrap items-center gap-2"><Badge tone={SEV.medium}>AI generated, not verified</Badge><Badge tone={res.accepted ? 'text-emerald-300 border-emerald-400/40' : 'text-red-300 border-red-400/40'}>{res.accepted ? 'stored as draft' : 'rejected'}</Badge>{res.model && <span className="text-xs text-text-secondary">{res.model}</span>}</div>
          {res.reason && <p className="mt-2 text-xs text-red-300">{res.reason}</p>}
          {res.rule && <pre className="mt-2 max-h-64 overflow-auto text-xs">{JSON.stringify(res.rule, null, 2)}</pre>}
          <p className="mt-2 text-xs text-text-secondary">{res.note}</p>
        </div>)}
    </GlassCard>
  );
}
