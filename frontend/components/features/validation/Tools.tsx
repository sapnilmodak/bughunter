'use client';

/** Version list, input checking and attack-path planning. None of these execute anything. */
import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { reasoningApi } from '@/lib/api/reasoning';
import { validationApi as api } from '@/lib/api/validation';
import { ENVIRONMENTS, Field, St, Table, btn, errMsg, inputCls } from './ui';

export function VersionsTable({ ws, id, selected, onSelect }: { ws: string; id: string; selected?: string; onSelect: (v: string) => void }) {
  const q = useQuery({ queryKey: ['vm', ws, 'versions', id], queryFn: () => api.versions(ws, id) });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error) return <ErrorBox error={new Error(errMsg(q.error))} onRetry={() => q.refetch()} />;
  if (!q.data?.items.length) return <Empty>No version registered.</Empty>;
  return (
    <Table head={['Version', 'Status', 'Risk', 'Signature', 'Integrity', 'Registered', 'Artifact sha256']}>
      {q.data.items.map((v) => (
        <tr key={v.version}>
          <td><button type="button" className="underline" aria-pressed={selected === v.version} onClick={() => onSelect(v.version)}>{v.version}</button>{selected === v.version ? ' (shown)' : ''}</td>
          <td><St v={v.status} /></td><td><St v={v.risk} /></td><td><St v={v.signature_status} /></td><td><St v={v.integrity_status} /></td>
          <td className="text-xs">{v.registered_by}<br />{fmt(v.registered_at)}</td><td className="font-mono text-xs" title={v.artifact_sha256}>{v.artifact_sha256.slice(0, 16)}…</td>
        </tr>
      ))}
    </Table>
  );
}

/** Asks the server whether `input` (JSON text) satisfies a module version's input schema and which targets it would touch. */
export function InputCheck({ ws, moduleId, version, input }: { ws: string; moduleId: string; version?: string; input: string }) {
  const m = useMutation({ mutationFn: (value: unknown) => api.validateInput(ws, { module_id: moduleId, version, input: value }) });
  const [bad, setBad] = useState(false);
  const { reset } = m;
  useEffect(() => { reset(); setBad(false); }, [moduleId, version, input, reset]);
  const run = () => {
    let value: unknown;
    try { value = input.trim() ? JSON.parse(input) : {}; } catch { setBad(true); return; }
    m.mutate(value);
  };
  return (
    <div className="text-sm">
      <button type="button" className={btn} disabled={!moduleId || m.isPending} onClick={run}>Validate input</button>
      {bad && <p role="alert" className="mt-1 text-xs text-red-700 dark:text-red-300">The input is not valid JSON.</p>}
      {m.error && <p role="alert" className="mt-1 text-xs text-red-700 dark:text-red-300">{errMsg(m.error)}</p>}
      {m.data && (
        <div role="status" className="mt-1 text-xs">
          <p><St v={m.data.valid ? 'ok' : 'invalid'} /> checked against version {m.data.version}</p>
          {m.data.errors.length > 0 && <ul className="list-disc pl-5 text-red-700 dark:text-red-300">{m.data.errors.map((e, i) => <li key={i}>{e}</li>)}</ul>}
          {m.data.valid && <p>Network targets: {m.data.targets.length ? m.data.targets.map((t) => `${t.host}${t.port ? `:${t.port}` : ''}`).join(', ') : 'none'}. Campaign scope is checked when the plan is validated, not here.</p>}
        </div>
      )}
    </div>
  );
}

export function ModuleInputTest({ ws, moduleId, version }: { ws: string; moduleId: string; version: string }) {
  const [input, setInput] = useState('');
  return (
    <div className="space-y-2">
      <Field label="Test input (JSON object)"><textarea aria-label="Test input" rows={3} value={input} onChange={(e) => setInput(e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
      <InputCheck ws={ws} moduleId={moduleId} version={version} input={input} />
    </div>
  );
}

/** Creates a DRAFT plan from the finding-backed steps of a stored attack path. */
export function PathPlanner({ ws, onOpen }: { ws: string; onOpen: (planId: string) => void }) {
  const camps = useQuery({ queryKey: ['vm', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const analyses = useQuery({ queryKey: ['vm', ws, 'analyses'], queryFn: () => reasoningApi.analyses(ws), retry: false });
  const [f, setF] = useState({ campaign_id: '', analysis_id: '', path_id: '', environment: 'lab', name: '' });
  const paths = useQuery({ queryKey: ['vm', ws, 'paths', f.analysis_id], queryFn: () => reasoningApi.paths(ws, f.analysis_id, { limit: 100 }), enabled: !!f.analysis_id, retry: false });
  const m = useMutation({ mutationFn: () => api.pathPlan(ws, { ...f, name: f.name.trim() || undefined }) });
  const set = (patch: Partial<typeof f>) => { setF({ ...f, ...patch }); m.reset(); };
  return (
    <Panel title="Plan from an attack path" subtitle="Adds one compatible active module per finding-backed step to a draft plan. The path is not executed and the plan cannot prove the chain.">
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Campaign"><select aria-label="Path plan campaign" className={inputCls} value={f.campaign_id} onChange={(e) => set({ campaign_id: e.target.value })}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name} ({c.status})</option>)}</select></Field>
        <Field label="Analysis"><select aria-label="Path plan analysis" className={inputCls} value={f.analysis_id} onChange={(e) => set({ analysis_id: e.target.value, path_id: '' })}><option value="">Select</option>{(analyses.data?.items ?? []).map((a) => <option key={a.analysis_id} value={a.analysis_id}>{fmt(a.created_at)} · {a.summary?.paths ?? '?'} paths · {a.analysis_id.slice(0, 8)}</option>)}</select></Field>
        <Field label="Path"><select aria-label="Path plan path" className={`${inputCls} max-w-xs`} value={f.path_id} disabled={!f.analysis_id} onChange={(e) => set({ path_id: e.target.value })}><option value="">Select</option>{(paths.data?.items ?? []).map((p) => <option key={p.path_id} value={p.path_id}>{p.entry} → {p.goal} ({p.level}, {p.status})</option>)}</select></Field>
        <Field label="Environment"><select aria-label="Path plan environment" className={inputCls} value={f.environment} onChange={(e) => set({ environment: e.target.value })}>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
        <Field label="Plan name (optional)"><input aria-label="Path plan name" maxLength={150} className={inputCls} value={f.name} onChange={(e) => set({ name: e.target.value })} /></Field>
        <button type="button" className={btn} disabled={!f.campaign_id || !f.path_id || m.isPending} onClick={() => m.mutate()}>Create draft plan</button>
      </div>
      {analyses.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">Attack path analyses unavailable: {errMsg(analyses.error)}</p>}
      {analyses.data && !analyses.data.items.length && <div className="mt-2"><Empty>No attack path analysis in this workspace. Run one under Attack Path Reasoning.</Empty></div>}
      {paths.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{errMsg(paths.error)}</p>}
      {m.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{errMsg(m.error)}</p>}
      {m.data && (
        <div role="status" className="mt-3 space-y-1 text-sm">
          <p>Draft plan <button type="button" className="underline" onClick={() => onOpen(m.data.plan.plan_id)}>{m.data.plan.name}</button> created. {m.data.note}.</p>
          <ul className="text-xs">{m.data.covered_steps.map((s) => <li key={s.step}>Step {s.step}: {s.module_id}{s.alternatives?.length ? ` (also compatible: ${s.alternatives.join(', ')})` : ''}</li>)}</ul>
          {m.data.uncovered_steps.length > 0 && <ul className="text-xs text-amber-700 dark:text-amber-300">{m.data.uncovered_steps.map((s) => <li key={s.step}>Step {s.step} not covered: {s.label} ({s.reason})</li>)}</ul>}
        </div>
      )}
    </Panel>
  );
}
