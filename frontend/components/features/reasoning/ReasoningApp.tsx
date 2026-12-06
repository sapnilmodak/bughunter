'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { workspacesApi } from '@/lib/api/workspaces';
import { REASONING_PERMISSIONS as P, reasoningApi, RsPath, RsPathSummary, RsPlan, RsRule, RsSim } from '@/lib/api/reasoning';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Drawer, Empty, ErrorBox, KV, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';
import { GitBranch, Layers, ShieldAlert } from 'lucide-react';
import { ConsoleHeader, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { DraftRulePanel, Investigate, Tasks } from './ReasoningExtras';
import { AnalysisDrawer, ReasoningOverview } from './ReasoningDetail';

type Tab = 'overview' | 'analysis' | 'paths' | 'remediation' | 'investigate' | 'rules' | 'tasks';
const TABS: { id: Tab; label: string }[] = [
  { id: 'overview', label: 'Overview' }, { id: 'analysis', label: 'Analyses' }, { id: 'paths', label: 'Attack Paths' }, { id: 'remediation', label: 'Remediation & What-if' }, { id: 'investigate', label: 'Investigate' }, { id: 'rules', label: 'Technique Rules' }, { id: 'tasks', label: 'Tasks' },
];
const IDS = new Set<string>(TABS.map((t) => t.id));
const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const PRE_TONE: Record<string, string> = { SATISFIED: 'text-emerald-300 border-emerald-400/40', UNSATISFIED: 'text-red-300 border-red-400/40', CONDITIONAL: 'text-amber-300 border-amber-400/40', UNKNOWN: 'text-orange-300 border-orange-400/40', NOT_EVALUATED: 'text-slate-300 border-slate-400/40' };
const PATH_TONE: Record<string, string> = { VALIDATED: 'text-emerald-300 border-emerald-400/40', CONDITIONAL: 'text-amber-300 border-amber-400/40', NEEDS_EVIDENCE: 'text-orange-300 border-orange-400/40', INVALIDATED: 'text-red-300 border-red-400/40' };
const EV_TONE: Record<string, string> = { VERIFIED: 'text-emerald-300 border-emerald-400/40', PARTIALLY_VERIFIED: 'text-cyan-300 border-cyan-400/40', INFERRED: 'text-amber-300 border-amber-400/40', MISSING: 'text-orange-300 border-orange-400/40', EXPIRED: 'text-orange-300 border-orange-400/40', CONTRADICTED: 'text-red-300 border-red-400/40', REJECTED: 'text-red-300 border-red-400/40' };
const useToast = () => useUIStore((s) => s.addToast);
const Need = ({ perm }: { perm: string }) => <p className="mb-2 text-xs text-text-secondary">Requires the {perm} permission.</p>;
const errMsg = (e: unknown) => (e as any)?.response?.data?.detail || (e as Error)?.message || 'request failed';

export function ReasoningApp() {
  const [tab, setTabState] = useState<Tab>('analysis');
  const [ws, setWs] = useState('');
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [detail, setDetail] = useState<string | null>(null);
  const [openPath, setOpenPath] = useState<string | null>(null);
  useEffect(() => {
    const read = () => { const h = window.location.hash.replace('#', ''); setTabState((IDS.has(h) ? h : 'analysis') as Tab); };
    read();
    window.addEventListener('hashchange', read);
    try { setWs(window.sessionStorage.getItem('ic.ws') || ''); } catch { /* storage unavailable */ }
    return () => window.removeEventListener('hashchange', read);
  }, []);
  const setTab = (t: Tab) => { window.location.hash = t; setTabState(t); };
  const { data: wsList, isLoading, error, refetch } = useQuery({ queryKey: ['rs', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList?.workspaces?.length) setWs(wsList.workspaces[0].workspace_id); }, [ws, wsList]);
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Attack Path Reasoning', TABS.find((t) => t.id === tab)?.label ?? '']}
        title="Attack Path Reasoning"
        icon={GitBranch}
        subtitle="Candidate attack chains computed deterministically from the canonical asset graph, findings, evidence and the identity graph. A path is a chain of configuration and evidence, never proof of compromise: unconfirmed findings, conditional prerequisites and unknown facts are shown as such. An AI model may explain a result but cannot create or change one."
        pills={<><Pill tone="live" dot>Deterministic</Pill></>}
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => { setWs(e.target.value); setAnalysisId(null); setDetail(null); setOpenPath(null); try { window.sessionStorage.setItem('ic.ws', e.target.value); } catch { /* ignore */ } }} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <TabRail ariaLabel="Reasoning sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS.map((t) => ({ id: t.id, label: t.label }))} />      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. <Link href="/workspaces" className="text-accent underline">Create one under Workspaces first.</Link></Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <ReasoningOverview ws={ws} onDetails={setDetail} onPaths={(id) => { setAnalysisId(id); setTab('paths'); }} onRun={() => setTab('analysis')} />}
          {tab === 'analysis' && <Analyses ws={ws} current={analysisId} onPick={(id) => { setAnalysisId(id); setTab('paths'); }} onDetails={setDetail} />}
          {tab === 'paths' && <Paths ws={ws} analysisId={analysisId} setAnalysisId={setAnalysisId} />}
          {tab === 'remediation' && <Remediation ws={ws} analysisId={analysisId} />}
          {tab === 'investigate' && <Investigate ws={ws} analysisId={analysisId} setAnalysisId={setAnalysisId} />}
          {tab === 'rules' && <Rules ws={ws} />}
          {tab === 'tasks' && <Tasks ws={ws} onOpenAnalysis={(id) => { setAnalysisId(id); setTab('paths'); }} />}
          {detail && <AnalysisDrawer ws={ws} id={detail} onClose={() => { if (!openPath) setDetail(null); }} onPaths={(id) => { setDetail(null); setAnalysisId(id); setTab('paths'); }} onPath={setOpenPath} />}
          {detail && openPath && <PathDrawer ws={ws} analysisId={detail} pathId={openPath} onClose={() => setOpenPath(null)} />}
        </main>
      )}
    </div>
  );
}

function Analyses({ ws, current, onPick, onDetails }: { ws: string; current: string | null; onPick: (id: string) => void; onDetails: (id: string) => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const perm = usePermissions();
  const [etype, setEtype] = useState('external');
  const [eid, setEid] = useState('');
  const list = useQuery({ queryKey: ['rs', ws, 'analyses'], queryFn: () => reasoningApi.analyses(ws) });
  const [bg, setBg] = useState(false);
  const run = useMutation({
    mutationFn: async () => {
      const entry = etype === 'external' ? { type: 'external' } : etype === 'asset' ? { type: 'asset', id: eid } : { type: 'identity', key: eid };
      if (bg) { await reasoningApi.analyzeBackground(ws, { entry }); return null; }
      return reasoningApi.analyze(ws, { entry });
    },
    onSuccess: (r) => {
      qc.invalidateQueries({ queryKey: ['rs', ws] });
      if (!r) { toast('Analysis queued. Follow it on the Tasks tab.', 'success'); return; }
      toast(`Analysis finished: ${r.paths} path(s)`, 'success'); onPick(r.analysis_id);
    },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  return (
    <div className="space-y-4">
      {list.data?.items?.[0] && (() => {
        const latest = list.data.items[0];
        const colors: Record<string, string> = { VALIDATED: '#34D399', CONDITIONAL: '#F7B540', NEEDS_EVIDENCE: '#FB923C', INVALIDATED: '#F65466' };
        const segs = Object.entries(latest.summary.by_status).map(([k, v]) => ({ id: k, label: k.replace('_', ' ').toLowerCase(), value: v as number, color: colors[k] ?? 'var(--muted)' }));
        return (
          <Panel tone="accent" icon={GitBranch} title="Latest analysis at a glance" aside={<span>{fmt(latest.created_at)}</span>}>
            <div className="grid grid-cols-1 items-center gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
              <RadialWheel segments={segs} centerValue={latest.summary.paths} centerLabel="attack paths" height={280} onSegmentClick={() => onPick(latest.analysis_id)} emptyLabel="This analysis found no paths." />
              <div className="grid grid-cols-2 gap-3">
                <StatTile label="Paths" value={latest.summary.paths} icon={GitBranch} tone="accent" onClick={() => onPick(latest.analysis_id)} />
                <StatTile label="Analyses run" value={list.data.items.length} icon={Layers} tone="blue" />
                <StatTile label="Limits hit" value={latest.summary.truncated.length} icon={ShieldAlert} tone={latest.summary.truncated.length ? 'amber' : 'green'} hint={latest.summary.truncated.join(', ') || 'none'} />
              </div>
            </div>
          </Panel>
        );
      })()}      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Run an analysis</h2>
        {!perm.has(P.analyze) && <Need perm={P.analyze} />}
        <div className="flex flex-wrap items-end gap-3 text-sm">
          <label className="text-text-secondary">Starting point
            <select aria-label="Starting point" value={etype} onChange={(e) => setEtype(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1">
              <option value="external">Externally discovered assets (ASM)</option>
              <option value="asset">A chosen asset (assumed foothold)</option>
              <option value="identity">A chosen identity (assumed compromised)</option>
            </select>
          </label>
          {etype !== 'external' && <input aria-label="Starting id" placeholder={etype === 'asset' ? 'asset id' : 'identity key'} value={eid} onChange={(e) => setEid(e.target.value)} className="w-72 rounded border border-veil/15 bg-transparent px-3 py-1.5" />}
          <label className="flex items-center gap-2 text-text-secondary"><input type="checkbox" checked={bg} onChange={(e) => setBg(e.target.checked)} />Run in background</label>
          <button type="button" disabled={!perm.has(P.analyze) || run.isPending || (etype !== 'external' && !eid)} onClick={() => run.mutate()} className="rounded border border-neon-cyan/50 px-3 py-1.5 text-neon-cyan disabled:opacity-40">{run.isPending ? 'Analysing…' : 'Analyse'}</button>
        </div>
        <p className="mt-2 text-xs text-text-secondary">The analysis freezes the current assets, relationships, findings, evidence and identity data into a content-addressed snapshot and records the rule-set digest, so it can be reproduced later. A chosen starting point is an assumption, and every path from it says so.</p>
      </GlassCard>
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Previous analyses</h2>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No analysis has been run in this workspace yet.</Empty> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>When</th><th>Paths</th><th>By status</th><th>Limits hit</th><th>Notes</th><th /></tr></thead>
            <tbody>{list.data.items.map((a) => (
              <tr key={a.analysis_id} className={`border-t border-veil/10 ${current === a.analysis_id ? 'bg-veil/5' : ''}`}>
                <td>{fmt(a.created_at)}</td><td>{a.summary.paths}</td>
                <td>{Object.entries(a.summary.by_status).map(([k, v]) => <span key={k} className="mr-1"><Badge tone={PATH_TONE[k]}>{k.replace('_', ' ').toLowerCase()} {v}</Badge></span>)}</td>
                <td>{a.summary.truncated.length ? <Badge tone={SEV.high}>{a.summary.truncated.join(', ')}</Badge> : <span className="text-text-secondary">none</span>}</td>
                <td className="max-w-xs text-xs text-text-secondary">{a.summary.notes.join(' ') || (a.summary.graph_truncated.length ? `graph truncated: ${a.summary.graph_truncated.join(', ')}` : '')}</td>
                <td className="whitespace-nowrap"><button type="button" className="mr-3 text-neon-cyan underline" onClick={() => onDetails(a.analysis_id)}>Details</button><button type="button" className="text-neon-cyan underline" onClick={() => onPick(a.analysis_id)}>Paths</button></td>
              </tr>))}</tbody></table>)}
      </GlassCard>
    </div>
  );
}

function Paths({ ws, analysisId, setAnalysisId }: { ws: string; analysisId: string | null; setAnalysisId: (id: string) => void }) {
  const [status, setStatus] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['rs', ws, 'analyses'], queryFn: () => reasoningApi.analyses(ws) });
  const id = analysisId || list.data?.items?.[0]?.analysis_id || null;
  const paths = useQuery({ queryKey: ['rs', ws, 'paths', id, status], queryFn: () => reasoningApi.paths(ws, id as string, { status: status || undefined, limit: 100 }), enabled: !!id });
  const cur = list.data?.items.find((a) => a.analysis_id === id);
  if (list.isLoading) return <LoadingSpinner />;
  if (!id) return <GlassCard><Empty>Run an analysis first (Analyses tab).</Empty></GlassCard>;
  return (
    <GlassCard>
      <div className="mb-3 flex flex-wrap items-center gap-3 text-sm">
        <label className="text-text-secondary">Analysis
          <select aria-label="Analysis" value={id} onChange={(e) => setAnalysisId(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1">
            {(list.data?.items ?? []).map((a) => <option key={a.analysis_id} value={a.analysis_id}>{fmt(a.created_at)} ({a.summary.paths})</option>)}
          </select>
        </label>
        <label className="text-text-secondary">Status
          <select aria-label="Status filter" value={status} onChange={(e) => setStatus(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1">
            <option value="">all</option><option value="VALIDATED">validated</option><option value="CONDITIONAL">conditional</option><option value="NEEDS_EVIDENCE">needs evidence</option><option value="INVALIDATED">invalidated</option>
          </select>
        </label>
        {cur && cur.summary.truncated.length > 0 && <Badge tone={SEV.high}>search limits reached: {cur.summary.truncated.join(', ')} (results may be incomplete)</Badge>}
      </div>
      {paths.isLoading ? <LoadingSpinner /> : paths.error ? <ErrorBox error={paths.error} onRetry={() => paths.refetch()} /> : !paths.data?.items.length ? <Empty>No path was found from the chosen starting point to any objective. That means none was derivable from the collected data, not that none exists.{cur?.summary.notes.length ? ` ${cur.summary.notes.join(' ')}` : ''}</Empty> : (
        <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Priority</th><th>Objective</th><th>Entry</th><th>Hops</th><th>Status</th><th>Evidence</th><th>Review</th></tr></thead>
          <tbody>{paths.data.items.map((p: RsPathSummary) => (
            <tr key={p.path_id} className="cursor-pointer border-t border-veil/10 hover:bg-veil/5" onClick={() => setOpen(p.path_id)}>
              <td><Badge tone={SEV[p.level]}>{p.level} · {p.score}</Badge></td><td className="max-w-xs">{p.goal}</td><td className="max-w-xs text-xs">{p.entry}</td><td>{p.hops}</td>
              <td><Badge tone={PATH_TONE[p.status]}>{p.status.replace('_', ' ').toLowerCase()}</Badge></td><td className="text-xs">{p.assessment.evidence_confidence}</td><td><StatusBadge value={p.review_status} /></td>
            </tr>))}</tbody></table>)}
      {open && <PathDrawer ws={ws} analysisId={id} pathId={open} onClose={() => setOpen(null)} />}
    </GlassCard>
  );
}

function PathDrawer({ ws, analysisId, pathId, onClose }: { ws: string; analysisId: string; pathId: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const perm = usePermissions();
  const [comment, setComment] = useState('');
  const q = useQuery({ queryKey: ['rs', ws, 'path', analysisId, pathId], queryFn: () => reasoningApi.path(ws, analysisId, pathId) });
  const review = useMutation({
    mutationFn: (status: string) => reasoningApi.review(ws, analysisId, pathId, status, comment || undefined),
    onSuccess: () => { toast('Review recorded', 'success'); qc.invalidateQueries({ queryKey: ['rs', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const explain = useMutation({ mutationFn: () => reasoningApi.explain(ws, analysisId, pathId), onError: (e) => toast(errMsg(e), 'error') });
  const p: RsPath | undefined = q.data;
  const download = useMutation({
    mutationFn: (kind: 'evidence' | 'report') => kind === 'report'
      ? reasoningApi.pathReport(ws, analysisId, pathId)
      : reasoningApi.pathEvidence(ws, analysisId, pathId),
    onSuccess: (blob, kind) => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `path-${kind}.json`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  return (
    <Drawer title="Attack path" onClose={onClose}>
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : p && (
        <div className="space-y-4 text-sm">
          <dl>
            <KV label="Objective">{p.goal.label}</KV>
            <KV label="Starting point">{p.entry.label} <span className="text-xs text-text-secondary">({p.entry.applicability})</span></KV>
            <KV label="Path status"><Badge tone={PATH_TONE[p.path_status]}>{p.path_status.replace('_', ' ').toLowerCase()}</Badge></KV>
            <KV label="Priority">{p.priority.level} ({p.priority.score}, {p.priority.version})</KV>
            <KV label="Evidence confidence">{p.assessment.evidence_confidence}</KV>
            <KV label="Logical feasibility">{p.assessment.logical_feasibility}</KV>
            <KV label="Potential impact">{p.impact.potential.join('; ')}</KV>
          </dl>
          <p className="text-xs text-text-secondary">{p.impact.note}</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={download.isPending} onClick={() => download.mutate('evidence')} className="rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">
              {download.isPending && download.variables === 'evidence' ? 'Downloading…' : 'Download evidence and timeline'}
            </button>
            <button type="button" disabled={download.isPending} onClick={() => download.mutate('report')} className="rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">
              {download.isPending && download.variables === 'report' ? 'Downloading…' : 'Download path report'}
            </button>
          </div>
          <h3 className="font-heading text-text-primary">Steps</h3>
          <ol className="space-y-3">
            {p.steps.map((s) => (
              <li key={s.index} className="rounded border border-veil/15 p-3">
                <div className="flex flex-wrap items-center gap-2"><strong>{s.index + 1}. {s.label}</strong><Badge>{s.kind}</Badge><Badge tone={EV_TONE[s.evidence_verification.state]}>{s.evidence_verification.state.replace('_', ' ').toLowerCase()}</Badge>{s.techniques.map((t) => <Badge key={t}>{t}</Badge>)}</div>
                {s.evidence_verification.details.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-text-secondary">{s.evidence_verification.details.map((d, i) => <li key={i}>{d}</li>)}</ul>}
                {s.preconditions.length > 0 && <ul className="mt-2 space-y-1 text-xs">{s.preconditions.map((c, i) => <li key={i}><Badge tone={PRE_TONE[c.status]}>{c.status.replace('_', ' ').toLowerCase()}</Badge> <span className="text-text-secondary">{c.kind.replace(/_/g, ' ')}:</span> {c.explanation}</li>)}</ul>}
                {s.mitigations.length > 0 && <p className="mt-1 text-xs text-text-secondary">Mitigations: {s.mitigations.join('; ')}</p>}
              </li>))}
          </ol>
          <h3 className="font-heading text-text-primary">Why this priority</h3>
          <ul className="space-y-1 text-xs">{p.priority.factors.map((f) => <li key={f.factor}><strong>{f.points >= 0 ? '+' : ''}{f.points}</strong> {f.factor.replace(/_/g, ' ')}: <span className="text-text-secondary">{f.why}</span></li>)}</ul>
          <p className="text-xs text-text-secondary">Not known to this analysis: {p.priority.missing_information.join('; ')}.</p>
          {p.assessment.uncertainty.assumptions.length > 0 && <p className="text-xs text-text-secondary">Assumptions: {p.assessment.uncertainty.assumptions.join('; ')}</p>}
          <h3 className="font-heading text-text-primary">Analyst review</h3>
          {!perm.has(P.analyze) && <Need perm={P.analyze} />}
          <p className="text-xs text-text-secondary">Current: <StatusBadge value={p.review_status} /></p>
          <textarea aria-label="Review comment" placeholder="Comment (required to dismiss or accept risk)" value={comment} onChange={(e) => setComment(e.target.value)} className="w-full rounded border border-veil/15 bg-transparent p-2" rows={2} />
          <div className="flex flex-wrap gap-2">{['confirmed', 'needs_evidence', 'dismissed', 'accepted_risk'].map((s) => <button key={s} type="button" disabled={!perm.has(P.analyze) || review.isPending} onClick={() => review.mutate(s)} className="rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">{s.replace('_', ' ')}</button>)}</div>
          <h3 className="font-heading text-text-primary">Recorded timeline</h3>
          {p.history.length === 0 ? (
            <p className="text-xs text-text-secondary">No events recorded for this path.</p>
          ) : (
            <ol className="space-y-2 text-xs text-text-secondary">
              {p.history.map((event, index) => (
                <li key={index}>
                  <details>
                    <summary className="cursor-pointer">{fmt(event.created_at)} · {event.actor} · {event.event}</summary>
                    <pre className="mt-1 whitespace-pre-wrap break-words">{JSON.stringify(event.detail, null, 2)}</pre>
                  </details>
                </li>
              ))}
            </ol>
          )}
          <h3 className="font-heading text-text-primary">AI explanation</h3>
          <p className="text-xs text-text-secondary">Optional. The model only rewrites the stored result in plain language; it cannot add steps or evidence and its text is never saved into the analysis. It must be enabled per workspace in Intelligence settings and a local model must be reachable.</p>
          <button type="button" disabled={!perm.has(P.analyze) || explain.isPending} onClick={() => explain.mutate()} className="rounded border border-neon-cyan/50 px-3 py-1 text-neon-cyan disabled:opacity-40">{explain.isPending ? 'Asking…' : 'Explain this path'}</button>
          {explain.data && <div className="rounded border border-amber-400/30 p-3"><Badge tone={SEV.medium}>AI generated, not verified</Badge><p className="mt-2 whitespace-pre-wrap">{explain.data.answer}</p>{explain.data.warnings.map((w) => <p key={w} className="mt-1 text-xs text-red-300">Warning: {w}</p>)}<p className="mt-2 text-xs text-text-secondary">{explain.data.disclaimer}</p></div>}
        </div>)}
    </Drawer>
  );
}

function Remediation({ ws, analysisId }: { ws: string; analysisId: string | null }) {
  const toast = useToast();
  const perm = usePermissions();
  const list = useQuery({ queryKey: ['rs', ws, 'analyses'], queryFn: () => reasoningApi.analyses(ws) });
  const id = analysisId || list.data?.items?.[0]?.analysis_id || null;
  const [plan, setPlan] = useState<RsPlan | null>(null);
  const [sim, setSim] = useState<RsSim | null>(null);
  const [text, setText] = useState('[{"op": "patch_finding", "finding_id": ""}]');
  const mk = useMutation({ mutationFn: () => reasoningApi.plan(ws, id as string), onSuccess: setPlan, onError: (e) => toast(errMsg(e), 'error') });
  const run = useMutation({
    mutationFn: () => reasoningApi.simulate(ws, id as string, JSON.parse(text)),
    onSuccess: setSim, onError: (e) => toast(e instanceof SyntaxError ? 'Changes must be valid JSON' : errMsg(e), 'error'),
  });
  if (!id) return <GlassCard><Empty>Run an analysis first (Analyses tab).</Empty></GlassCard>;
  return (
    <div className="space-y-4">
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">Remediation plan</h2>
        {!perm.has(P.analyze) && <Need perm={P.analyze} />}
        <p className="mb-2 text-xs text-text-secondary">Candidate fixes come only from the steps of the discovered paths. They are chosen by greedy set cover and then verified by re-running the analysis on a simulated copy. An action is marked effective only if the simulation really removed the paths it was chosen for.</p>
        <button type="button" disabled={!perm.has(P.analyze) || mk.isPending} onClick={() => mk.mutate()} className="rounded border border-neon-cyan/50 px-3 py-1.5 text-sm text-neon-cyan disabled:opacity-40">{mk.isPending ? 'Planning…' : 'Build plan'}</button>
        {plan && (
          <div className="mt-3 space-y-2 text-sm">
            {plan.simulation && <p>Simulation: {plan.simulation.paths_before} path(s) before, {plan.simulation.paths_after} after; {plan.simulation.new_paths_introduced.length} new.</p>}
            <ol className="list-decimal space-y-1 pl-5">{plan.actions.map((a, i) => <li key={i}>{a.description} <span className="text-xs text-text-secondary">(covers {a.paths_covered.length} path(s))</span> {a.verified_effective === true ? <Badge tone="text-emerald-300 border-emerald-400/40">verified by simulation</Badge> : <Badge tone="text-orange-300 border-orange-400/40">not shown effective</Badge>}</li>)}</ol>
            {plan.manual_actions.length > 0 && <><h3 className="font-heading text-text-primary">Needs a manual change (cannot be simulated)</h3><ul className="list-disc pl-5 text-xs">{plan.manual_actions.map((m, i) => <li key={i}>{m.description}</li>)}</ul></>}
            {plan.unplanned_paths.length > 0 && <p className="text-xs text-amber-300">{plan.unplanned_paths.length} path(s) are not covered by any simulated action.</p>}
            <ul className="list-disc pl-5 text-xs text-text-secondary">{plan.caveats.map((c) => <li key={c}>{c}</li>)}</ul>
          </div>)}
      </GlassCard>
      <GlassCard>
        <h2 className="mb-2 font-heading text-text-primary">What-if simulator</h2>
        <p className="mb-2 text-xs text-text-secondary">Operations: patch_finding (finding_id), remove_relationship (rel_type, src, dst), remove_asset (asset_id), and the identity operations remove_membership, detach_policy, remove_trust, disable_principal, remove_edge, scope_policy. Runs on a copy of the stored snapshot; nothing live is changed.</p>
        <textarea aria-label="Proposed changes (JSON)" value={text} onChange={(e) => setText(e.target.value)} rows={4} className="w-full rounded border border-veil/15 bg-transparent p-2 font-mono text-xs" />
        <button type="button" disabled={!perm.has(P.analyze) || run.isPending} onClick={() => run.mutate()} className="mt-2 rounded border border-neon-cyan/50 px-3 py-1.5 text-sm text-neon-cyan disabled:opacity-40">{run.isPending ? 'Simulating…' : 'Simulate'}</button>
        {sim && <div className="mt-3 text-sm"><p>{sim.paths_before} path(s) before, {sim.paths_after} after; eliminated {sim.eliminated.length}, remaining {sim.remaining.length}, newly introduced {sim.introduced.length}.</p><ul className="list-disc pl-5 text-xs text-text-secondary">{sim.applied.map((a, i) => <li key={i}>{a}</li>)}</ul></div>}
      </GlassCard>
    </div>
  );
}

function Rules({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const perm = usePermissions();
  const [def, setDef] = useState('');
  const [comment, setComment] = useState('');
  const q = useQuery({ queryKey: ['rs', ws, 'rules'], queryFn: () => reasoningApi.rules(ws) });
  const refresh = () => qc.invalidateQueries({ queryKey: ['rs', ws, 'rules'] });
  const propose = useMutation({ mutationFn: () => reasoningApi.proposeRule(ws, JSON.parse(def)), onSuccess: () => { toast('Rule stored as a draft', 'success'); refresh(); }, onError: (e) => toast(e instanceof SyntaxError ? 'Rule must be valid JSON' : errMsg(e), 'error') });
  const decide = useMutation({ mutationFn: (v: { r: RsRule; d: string }) => reasoningApi.reviewRule(ws, v.r.rule_id, v.r.version, v.d, comment), onSuccess: () => { toast('Review recorded', 'success'); refresh(); }, onError: (e) => toast(errMsg(e), 'error') });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const row = (r: RsRule, review: boolean) => (
    <tr key={`${r.rule_id}@${r.version}`} className="border-t border-veil/10 align-top">
      <td><code>{r.rule_id}</code> v{r.version}</td><td className="max-w-md">{r.name}<p className="text-xs text-text-secondary">{r.from_state} to {r.to_state}; needs {r.prerequisites.join(', ') || 'nothing'}</p></td>
      <td><StatusBadge value={r.status} /></td><td className="text-xs">{r.origin}{r.proposer ? ` · by ${r.proposer}` : ''}</td>
      <td>{review && r.status === 'draft' && perm.has(P.review) && <span className="flex gap-1"><button type="button" onClick={() => decide.mutate({ r, d: 'approve' })} className="rounded border border-emerald-400/40 px-2 py-0.5 text-xs">approve</button><button type="button" onClick={() => decide.mutate({ r, d: 'reject' })} className="rounded border border-red-400/40 px-2 py-0.5 text-xs">reject</button></span>}</td>
    </tr>);
  return (
    <div className="space-y-4">
      <DraftRulePanel ws={ws} onDone={refresh} />
      <GlassCard>
        <h2 className="mb-1 font-heading text-text-primary">Baseline technique rules</h2>
        <p className="mb-2 text-xs text-text-secondary">{q.data?.pack.imported_note}</p>
        <table className="w-full text-sm"><tbody>{q.data?.baseline.map((r) => row(r, false))}</tbody></table>
      </GlassCard>
      <GlassCard>
        <h2 className="mb-1 font-heading text-text-primary">Workspace rules</h2>
        <p className="mb-2 text-xs text-text-secondary">Rules are data checked against a strict schema; only approved rules take part in an analysis. A rule can never be approved by whoever proposed it, and an AI-drafted rule needs a human reviewer. A review comment is mandatory.</p>
        {!q.data?.workspace.length ? <Empty>No workspace-specific rules.</Empty> : <table className="w-full text-sm"><tbody>{q.data.workspace.map((r) => row(r, true))}</tbody></table>}
        {perm.has(P.review) && <input aria-label="Review comment" placeholder="Review comment (required)" value={comment} onChange={(e) => setComment(e.target.value)} className="mt-2 w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />}
        {!perm.has(P.analyze) ? <Need perm={P.analyze} /> : (
          <div className="mt-3"><textarea aria-label="Rule definition (JSON)" placeholder="Rule definition as JSON (see the baseline rules for the shape)" value={def} onChange={(e) => setDef(e.target.value)} rows={5} className="w-full rounded border border-veil/15 bg-transparent p-2 font-mono text-xs" />
            <button type="button" disabled={!def || propose.isPending} onClick={() => propose.mutate()} className="mt-2 rounded border border-neon-cyan/50 px-3 py-1.5 text-sm text-neon-cyan disabled:opacity-40">Propose rule (draft)</button></div>)}
      </GlassCard>
    </div>
  );
}
