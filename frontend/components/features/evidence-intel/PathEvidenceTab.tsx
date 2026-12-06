'use client';

import { useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { ElementState, EVIDENCE_PERMISSIONS as P, PathEvidence, PathStep, evidenceApi as api } from '@/lib/api/evidence-intel';
import { Drawer, Field, St, Table, btn, errMsg, inputCls, short } from './ui';
import { AssetImpactPanel, ImpactBody, LinkResultForm } from './Tools';

type Perm = { has: (p: string) => boolean; loading: boolean };
const COLOR: Record<ElementState, string> = { OBSERVED: '#22d3ee', VALIDATED: '#34d399', INFERRED: '#fbbf24', HYPOTHETICAL: '#94a3b8', DISPROVEN: '#f87171', INCONCLUSIVE: '#fb923c' };
const MEANING: Record<ElementState, string> = {
  OBSERVED: 'Source evidence collected by the platform supports this step; no validation was run.',
  VALIDATED: 'A non-destructive validation directly observed the condition for this step.',
  INFERRED: 'Derived from a version match or unconfirmed finding; not a confirmation.',
  HYPOTHETICAL: 'Enabled only by an assumption or a missing prerequisite; no evidence.',
  DISPROVEN: 'A validation directly observed that the condition does not hold.',
  INCONCLUSIVE: 'Validation ran but could not decide.',
};

/** Attack-path evidence inspector. Colours are the evidence state of ONE step; nothing animates, nothing implies the path was executed. */
export function PathEvidenceTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [analysis, setAnalysis] = useState(''); const [path, setPath] = useState(''); const [submitted, setSubmitted] = useState<{ a: string; p: string } | null>(null);
  const [selStep, setSelStep] = useState<number | null>(null); const [selNode, setSelNode] = useState<string | null>(null);
  const q = useQuery({ queryKey: ['ei', ws, 'path', submitted?.a, submitted?.p], queryFn: () => api.pathEvidence(ws, submitted!.p, submitted!.a || undefined), enabled: !!submitted, retry: false });
  const sync = useMutation({ mutationFn: () => api.syncPath(ws, submitted!.p, submitted!.a), onSuccess: () => q.refetch() });
  const d = q.data;
  return (
    <>
      <Panel title="Attack path evidence inspector" subtitle="Which steps of a stored attack path are backed by evidence, how strongly, and what is still missing. Validating steps never proves the path.">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setSelStep(null); setSelNode(null); setSubmitted({ a: analysis.trim(), p: path.trim() }); }}>
          <Field label="Analysis id"><input aria-label="Analysis id" value={analysis} onChange={(e) => setAnalysis(e.target.value)} className={`${inputCls} w-72`} /></Field>
          <Field label="Path id"><input aria-label="Path id" value={path} onChange={(e) => setPath(e.target.value)} className={`${inputCls} w-72`} /></Field>
          <button type="submit" className={btn} disabled={!path.trim()}>Inspect</button>
          {submitted && perm.has(P.write) && submitted.a && <button type="button" className={btn} disabled={sync.isPending} onClick={() => sync.mutate()}>Link validation results</button>}
        </form>
        {sync.data && <p role="status" className="mt-2 text-sm">Linked {sync.data.linked} new result(s); {sync.data.already_linked} already linked.</p>}
        {q.isFetching && <LoadingSpinner />}
        {q.error && <div className="mt-3"><ErrorBox error={q.error} /></div>}
        {!submitted && <div className="mt-3"><Empty>Enter an analysis id and a path id from Attack Path Reasoning.</Empty></div>}
      </Panel>
      {d && (
        <>
          <Panel title={d.objective ?? 'Attack path'} subtitle={d.note}>
            <div className="mb-3 flex flex-wrap gap-2 text-xs">{(Object.keys(COLOR) as ElementState[]).map((s) => <span key={s} title={MEANING[s]} className="inline-flex items-center gap-1"><span className="inline-block h-3 w-3 rounded-full" style={{ background: COLOR[s] }} />{s.toLowerCase()} ({d.summary.by_state[s] ?? 0})</span>)}</div>
            <p className="mb-2 text-sm">Chain proven end to end: <b>{d.chain_proven ? 'yes' : 'no'}</b> · {d.summary.steps_with_validation}/{d.summary.total_steps} steps have a validation result{d.summary.has_disproven_step ? ' · at least one step was DISPROVEN' : ''}</p>
            <PathGraph d={d} selStep={selStep} selNode={selNode} onStep={(i) => { setSelStep(i); setSelNode(null); }} onNode={(n) => { setSelNode(n); setSelStep(null); }} />
          </Panel>
          <Panel title="Business impact" subtitle="Potential impact if the goal asset were compromised. Inputs and formula are shown; no loss figure is invented.">
            <ImpactBody i={d.business_impact} />
          </Panel>
          <Panel title="Missing evidence and assumptions">
            {d.missing_evidence.length ? <Table head={['Step', 'Gap']}>{d.missing_evidence.map((m, i) => <tr key={i}><td>{m.step}</td><td className="text-xs">{m.gap}</td></tr>)}</Table> : <Empty>No gaps recorded.</Empty>}
          </Panel>
          {perm.has(P.write) && <Panel title="Link evidence to the whole path"><LinkResultForm key={d.path_id} ws={ws} analysis={d.analysis_id} path={d.path_id} kind="path" /></Panel>}
          {selStep !== null && <StepDrawer key={selStep} ws={ws} analysis={d.analysis_id} path={d.path_id} step={d.steps.find((s) => s.index === selStep)!} canLink={perm.has(P.write)} onClose={() => setSelStep(null)} />}
          {selNode && <NodeDrawer key={selNode} ws={ws} analysis={d.analysis_id} path={d.path_id} node={selNode} canLink={perm.has(P.write)} onClose={() => setSelNode(null)} />}
        </>
      )}
      <AssetImpactPanel ws={ws} />
    </>
  );
}

function PathGraph({ d, selStep, selNode, onStep, onNode }: { d: PathEvidence; selStep: number | null; selNode: string | null; onStep: (i: number) => void; onNode: (n: string) => void }) {
  const nodes = useMemo(() => {
    const order: string[] = []; const names: Record<string, string> = {};
    d.steps.forEach((s) => [s.from, s.to].forEach((e) => { const id = `${e.state[0]}:${e.state[1]}`; if (!order.includes(id)) { order.push(id); names[id] = e.name; } }));
    return order.map((id, i) => ({ id, name: names[id], x: 70 + i * 150, y: i % 2 ? 120 : 60 }));
  }, [d]);
  const pos = (id: string) => nodes.find((n) => n.id === id)!;
  const width = Math.max(420, nodes.length * 150 + 40);
  return (
    <div className="overflow-x-auto">
      <svg role="img" aria-label="Attack path graph: nodes are states, edges are steps coloured by evidence state" width={width} height={190}>
        {d.steps.map((s) => {
          const a = pos(`${s.from.state[0]}:${s.from.state[1]}`), b = pos(`${s.to.state[0]}:${s.to.state[1]}`);
          return (
            <g key={s.index} onClick={() => onStep(s.index)} style={{ cursor: 'pointer' }} role="button" aria-label={`Step ${s.index} ${s.state}`}>
              <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={COLOR[s.state]} strokeWidth={selStep === s.index ? 6 : 3} strokeDasharray={s.state === 'HYPOTHETICAL' || s.state === 'INFERRED' ? '6 4' : undefined} />
              <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 6} fontSize="10" fill="currentColor" textAnchor="middle">{s.index}: {s.state.toLowerCase()}</text>
            </g>
          );
        })}
        {nodes.map((n) => (
          <g key={n.id} onClick={() => onNode(n.id)} style={{ cursor: 'pointer' }} role="button" aria-label={`Node ${n.name}`}>
            <circle cx={n.x} cy={n.y} r={selNode === n.id ? 16 : 12} fill="var(--panel, #0b1220)" stroke="currentColor" strokeWidth={2} />
            <text x={n.x} y={n.y + 30} fontSize="10" fill="currentColor" textAnchor="middle">{n.name.length > 18 ? n.name.slice(0, 17) + '…' : n.name}</text>
          </g>
        ))}
      </svg>
      <p className="text-xs text-text-secondary">Click a step or a node to inspect its evidence. Dashed = inferred or hypothetical. The picture is a static rendering of recorded state.</p>
    </div>
  );
}

function StepDrawer({ ws, analysis, path, step, canLink, onClose }: { ws: string; analysis: string; path: string; step: PathStep; canLink: boolean; onClose: () => void }) {
  const el = useQuery({ queryKey: ['ei', ws, 'edge', path, step.index], queryFn: () => api.edgeEvidence(ws, `${path}#${step.index}`, analysis) });
  return (
    <Drawer title={`Step ${step.index}: ${step.label}`} onClose={onClose}>
      <div className="space-y-3 text-sm">
        <p><St v={step.state} /> <span className="text-xs text-text-secondary">{MEANING[step.state]}</span></p>
        <p className="text-xs">Phase 3 evidence: {step.evidence_verification ?? 'none'} (base state {step.phase3_state.toLowerCase()}) · confidence {step.confidence ?? '-'}</p>
        <h4 className="font-medium">Validation links</h4>
        {step.links.length ? <Table head={['State', 'Module', 'Method', 'Observed', 'By']}>{step.links.map((l) => <tr key={l.link_id}><td><St v={l.state} /></td><td className="text-xs">{l.module_ref}</td><td className="text-xs">{l.methodology}</td><td className="text-xs">{fmt(l.observed_at)}</td><td className="text-xs">{l.linked_by}</td></tr>)}</Table> : <Empty>No validation result is linked.</Empty>}
        <h4 className="font-medium">Evidence artifacts</h4>
        {step.evidence.artifacts.length ? <Table head={['Artifact', 'SHA-256', 'Last verification']}>{step.evidence.artifacts.map((a: any) => <tr key={a.artifact_id}><td>{a.name}</td><td className="font-mono text-xs">{short(a.sha256)}</td><td><St v={a.last_verification ?? 'NEVER_VERIFIED'} /></td></tr>)}</Table> : <Empty>No evidence artifact.</Empty>}
        <h4 className="font-medium">Findings</h4>
        {step.evidence.findings.length ? <ul className="text-xs">{step.evidence.findings.map((f: any) => <li key={f.finding_id}>{f.title} · {f.severity} · {f.verification_status}</li>)}</ul> : <Empty>No related finding.</Empty>}
        <h4 className="font-medium">Missing evidence</h4>
        {step.missing_evidence.length ? <ul className="list-disc pl-5 text-xs">{step.missing_evidence.map((m, i) => <li key={i}>{m}</li>)}</ul> : <Empty>None recorded.</Empty>}
        {step.unverified_assumptions.length > 0 && <><h4 className="font-medium">Unverified assumptions</h4><ul className="list-disc pl-5 text-xs">{step.unverified_assumptions.map((a, i) => <li key={i}>{typeof a === 'string' ? a : JSON.stringify(a)}</li>)}</ul></>}
        {el.data && <p className="text-xs text-text-secondary">Element {el.data.element_id}: {el.data.links.length} link(s).</p>}
        {canLink && <LinkResultForm ws={ws} analysis={analysis} path={path} kind="edge" stepIndex={step.index} />}
      </div>
    </Drawer>
  );
}

function NodeDrawer({ ws, analysis, path, node, canLink, onClose }: { ws: string; analysis: string; path: string; node: string; canLink: boolean; onClose: () => void }) {
  const el = useQuery({ queryKey: ['ei', ws, 'node', node], queryFn: () => api.nodeEvidence(ws, node, analysis) });
  return (
    <Drawer title={`Node ${node}`} onClose={onClose}>
      {el.isLoading ? <LoadingSpinner /> : el.error || !el.data ? <ErrorBox error={el.error} onRetry={() => el.refetch()} /> : (
        <div className="space-y-2 text-sm">
          <p><St v={el.data.state} /></p>
          {el.data.missing_evidence.length > 0 && <ul className="list-disc pl-5 text-xs">{el.data.missing_evidence.map((m, i) => <li key={i}>{m}</li>)}</ul>}
          {el.data.evidence.artifacts.length > 0 && <Table head={['Artifact', 'SHA-256']}>{el.data.evidence.artifacts.map((a: any) => <tr key={a.artifact_id}><td>{a.name}</td><td className="font-mono text-xs">{short(a.sha256)}</td></tr>)}</Table>}
          {el.data.evidence.findings.length > 0 && <ul className="text-xs">{el.data.evidence.findings.map((f: any) => <li key={f.finding_id}>{f.title} · {f.severity}</li>)}</ul>}
          <p className="text-xs text-text-secondary">Node evidence comes only from results explicitly linked to this node; step evidence is shown on the edges.</p>
          {canLink && <LinkResultForm ws={ws} analysis={analysis} path={path} kind="node" elementId={node} />}
        </div>
      )}
    </Drawer>
  );
}
