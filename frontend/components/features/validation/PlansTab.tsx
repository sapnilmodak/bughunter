'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { intelligenceApi } from '@/lib/api/intelligence';
import { Compat, Plan, PlanCheck, VALIDATION_PERMISSIONS as P, validationApi as api } from '@/lib/api/validation';
import { Drawer, ENVIRONMENTS, Field, Json, Pager, PreList, ReasonAction, St, Table, btn, errMsg, inputCls } from './ui';
import { InputCheck, PathPlanner } from './Tools';

type Perm = { has: (p: string) => boolean; loading: boolean };

function useAssets(ws: string) {
  return useQuery({ queryKey: ['vm', ws, 'assets'], queryFn: () => intelligenceApi.assets(ws, { limit: 200 }) });
}
function useCampaigns(ws: string) {
  return useQuery({ queryKey: ['vm', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
}

/** Compatibility checker + precondition analyzer: which active modules fit an asset, and exactly why not. */
export function CompatibilityTab({ ws }: { ws: string }) {
  const assets = useAssets(ws); const camps = useCampaigns(ws);
  const [asset, setAsset] = useState(''); const [env, setEnv] = useState('lab'); const [camp, setCamp] = useState(''); const [all, setAll] = useState(true); const [finding, setFinding] = useState('');
  const [pick, setPick] = useState<Compat | null>(null);
  const run = useMutation({ mutationFn: () => api.compatibility(ws, { asset_id: asset, environment: env, campaign_id: camp || undefined, finding_id: finding || undefined, include_incompatible: all }) });
  return (
    <>
      <Panel title="Compatibility checker" subtitle="Evaluates every active module against the asset, environment and (optionally) campaign scope. Nothing is executed.">
        <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setPick(null); run.mutate(); }}>
          <Field label="Asset"><select aria-label="Asset" value={asset} onChange={(e) => setAsset(e.target.value)} className={`${inputCls} w-72`}><option value="">Select an asset</option>{(assets.data?.items ?? []).map((a) => <option key={a.asset_id} value={a.asset_id}>{a.canonical_key} ({a.asset_type})</option>)}</select></Field>
          <Field label="Environment"><select aria-label="Environment" value={env} onChange={(e) => setEnv(e.target.value)} className={inputCls}>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Campaign (for scope check)"><select aria-label="Campaign" value={camp} onChange={(e) => setCamp(e.target.value)} className={inputCls}><option value="">None</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name} ({c.status})</option>)}</select></Field>
          <Field label="Finding id (optional)"><input aria-label="Finding id" value={finding} onChange={(e) => setFinding(e.target.value)} className={`${inputCls} w-44`} /></Field>
          <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> include incompatible</label>
          <button type="submit" className={btn} disabled={!asset || run.isPending}>Check</button>
        </form>
        {assets.isLoading && <LoadingSpinner />}
        {run.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{errMsg(run.error)}</p>}
        {run.data && (run.data.items.length === 0 ? <div className="mt-3"><Empty>No active module fits this asset in {env}.</Empty></div> : (
          <div className="mt-3"><Table head={['Module', 'Version', 'Risk', 'Compatible', 'Reasons / prerequisites']}>{run.data.items.map((c) => (
            <tr key={c.module_id}><td><button type="button" className="underline" onClick={() => setPick(c)}>{c.name}</button></td><td>{c.version}</td><td><St v={c.risk} /></td><td><St v={c.compatible ? 'SATISFIED' : 'UNSATISFIED'} /></td>
              <td className="text-xs">{c.reasons.join('; ') || <>prerequisites <St v={c.preconditions.overall} /></>}</td></tr>))}</Table></div>
        ))}
      </Panel>
      {pick && <Drawer title={`${pick.name} ${pick.version}`} onClose={() => setPick(null)}><PreList a={pick.preconditions} /><h4 className="mt-4 font-medium">Input template for this asset</h4><Json v={pick.input_template} />
        <h4 className="mt-4 font-medium">Expected observations</h4><ul className="text-xs">{pick.expected_observations.map((o) => <li key={o.name}>{o.name}</li>)}</ul></Drawer>}
      <PreconditionAnalyzer ws={ws} assets={assets.data?.items ?? []} camps={camps.data?.items ?? []} />
    </>
  );
}

function PreconditionAnalyzer({ ws, assets, camps }: { ws: string; assets: { asset_id: string; canonical_key: string }[]; camps: { campaign_id: string; name: string }[] }) {
  const mods = useQuery({ queryKey: ['vm', ws, 'modules-active'], queryFn: () => api.modules(ws, { status: 'active', limit: 200 }) });
  const [mod, setMod] = useState(''); const [asset, setAsset] = useState(''); const [env, setEnv] = useState('lab'); const [camp, setCamp] = useState('');
  const run = useMutation({ mutationFn: () => api.preconditions(ws, { module_id: mod, asset_id: asset, environment: env, campaign_id: camp || undefined }) });
  return (
    <Panel title="Precondition analyzer" subtitle="Each prerequisite is SATISFIED, UNSATISFIED, UNKNOWN, CONDITIONAL or NOT_EVALUATED. Unknown is never treated as satisfied and never as a vulnerability conclusion.">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); run.mutate(); }}>
        <Field label="Module"><select aria-label="Module" value={mod} onChange={(e) => setMod(e.target.value)} className={inputCls}><option value="">Select</option>{(mods.data?.items ?? []).map((m) => <option key={m.module_id} value={m.module_id}>{m.name}</option>)}</select></Field>
        <Field label="Asset"><select aria-label="Analyzer asset" value={asset} onChange={(e) => setAsset(e.target.value)} className={`${inputCls} w-64`}><option value="">Select</option>{assets.map((a) => <option key={a.asset_id} value={a.asset_id}>{a.canonical_key}</option>)}</select></Field>
        <Field label="Environment"><select aria-label="Analyzer environment" value={env} onChange={(e) => setEnv(e.target.value)} className={inputCls}>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
        <Field label="Campaign"><select aria-label="Analyzer campaign" value={camp} onChange={(e) => setCamp(e.target.value)} className={inputCls}><option value="">None</option>{camps.map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>)}</select></Field>
        <button type="submit" className={btn} disabled={!mod || !asset || run.isPending}>Analyze</button>
      </form>
      {run.error && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{errMsg(run.error)}</p>}
      {run.data && <div className="mt-3">{run.data.environment_problem && <p className="mb-2 text-sm text-red-700 dark:text-red-300">{run.data.environment_problem}</p>}<PreList a={run.data} /></div>}
    </Panel>
  );
}

/** Plan builder (select campaign → assets/modules → input → validate → create) and the plans list with approval workflow. */
export function PlansTab({ ws, perm }: { ws: string; perm: Perm }) {
  const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0); const [open, setOpen] = useState<string | null>(null); const [build, setBuild] = useState(false);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'plans', status, offset], queryFn: () => api.plans(ws, { status: status || undefined, limit: 25, offset }), refetchInterval: 20000 });
  return (
    <>
      <Panel title="Validation plans" subtitle="A plan is validated, submitted and approved by a different person before anything runs. Execution re-checks the module, scope and campaign state at run time."
        aside={perm.has(P.manage) ? <button type="button" className={btn} onClick={() => setBuild((v) => !v)}>{build ? 'Close builder' : 'New plan'}</button> : null}>
        {build && <PlanBuilder ws={ws} onDone={(id) => { setBuild(false); refetch(); setOpen(id); }} />}
        <div className="mb-3"><select aria-label="Plan status" value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }} className={inputCls}><option value="">All status</option>{['draft', 'validated', 'submitted', 'approved', 'rejected', 'completed', 'cancelled', 'invalid', 'superseded'].map((s) => <option key={s}>{s}</option>)}</select></div>
        {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : data.items.length === 0 ? <Empty>No plans yet.</Empty> : (
          <><Table head={['Plan', 'Status', 'Version', 'Risk', 'Environment', 'Created by', 'Created']}>{data.items.map((p) => <tr key={p.plan_id}><td><button type="button" className="underline" onClick={() => setOpen(p.plan_id)}>{p.name}</button></td><td><St v={p.status} /></td><td>{p.plan_version}</td><td><St v={p.risk} /></td><td className="text-xs">{p.environment}</td><td className="text-xs">{p.created_by}</td><td className="text-xs">{fmt(p.created_at)}</td></tr>)}</Table>
            <Pager total={data.total} limit={data.limit} offset={data.offset} onChange={setOffset} /></>
        )}
      </Panel>
      {perm.has(P.manage) && <PathPlanner ws={ws} onOpen={(id) => { refetch(); setOpen(id); }} />}
      {open && <PlanDrawer ws={ws} id={open} perm={perm} onClose={() => setOpen(null)} />}
    </>
  );
}

interface Draft { asset_id: string; module_id: string; input: string; finding_id: string }

function PlanBuilder({ ws, onDone }: { ws: string; onDone: (id: string) => void }) {
  const assets = useAssets(ws); const camps = useCampaigns(ws);
  const mods = useQuery({ queryKey: ['vm', ws, 'modules-active'], queryFn: () => api.modules(ws, { status: 'active', limit: 200 }) });
  const [step, setStep] = useState(1); const [camp, setCamp] = useState(''); const [env, setEnv] = useState('lab'); const [name, setName] = useState('');
  const [items, setItems] = useState<Draft[]>([{ asset_id: '', module_id: '', input: '', finding_id: '' }]); const [msg, setMsg] = useState<string | null>(null); const [checks, setChecks] = useState<string[]>([]);
  const upd = (i: number, k: keyof Draft, v: string) => setItems((xs) => xs.map((x, n) => (n === i ? { ...x, [k]: v } : x)));
  const fill = async (i: number) => {
    const it = items[i]; if (!it.asset_id || !it.module_id) return;
    try { const c = await api.compatibility(ws, { asset_id: it.asset_id, environment: env, campaign_id: camp || undefined, include_incompatible: true }); const m = c.items.find((x) => x.module_id === it.module_id); if (m) { upd(i, 'input', JSON.stringify(m.input_template)); setChecks((cs) => [...cs.filter((x) => !x.startsWith(`#${i + 1} `)), ...(m.compatible ? [] : [`#${i + 1} not compatible: ${m.reasons.join('; ')}`])]); } } catch (e) { setMsg(errMsg(e)); }
  };
  const parse = (s: string) => { try { return s.trim() ? JSON.parse(s) : {}; } catch { return null; } };
  const bad = items.some((x) => !x.asset_id || !x.module_id || parse(x.input) === null);
  const create = useMutation({
    mutationFn: () => api.createPlan(ws, { campaign_id: camp, name, environment: env, items: items.map((x) => ({ asset_id: x.asset_id, module_id: x.module_id, input: parse(x.input), finding_id: x.finding_id || undefined })) }),
    onSuccess: (p: Plan) => onDone(p.plan_id), onError: (e) => setMsg(errMsg(e)),
  });
  return (
    <div className="mb-4 rounded border border-veil/15 p-3">
      <p className="mb-2 text-xs text-text-secondary">Step {step} of 3: {['campaign and environment', 'assets, modules and inputs', 'review'][step - 1]}</p>
      {step === 1 && (
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Campaign (must be active to run)"><select aria-label="Plan campaign" value={camp} onChange={(e) => setCamp(e.target.value)} className={inputCls}><option value="">Select</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name} ({c.status})</option>)}</select></Field>
          <Field label="Environment"><select aria-label="Plan environment" value={env} onChange={(e) => setEnv(e.target.value)} className={inputCls}>{ENVIRONMENTS.map((x) => <option key={x}>{x}</option>)}</select></Field>
          <Field label="Plan name"><input aria-label="Plan name" value={name} onChange={(e) => setName(e.target.value)} className={`${inputCls} w-64`} maxLength={150} /></Field>
          <button type="button" className={btn} disabled={!camp || !name.trim()} onClick={() => setStep(2)}>Next</button>
        </div>
      )}
      {step === 2 && (
        <div className="space-y-3">
          {items.map((it, i) => (
            <div key={i} className="grid gap-2 rounded border border-veil/10 p-2 md:grid-cols-2">
              <Field label={`Item ${i + 1}: asset`}><select aria-label={`Item ${i + 1} asset`} value={it.asset_id} onChange={(e) => upd(i, 'asset_id', e.target.value)} className={inputCls}><option value="">Select</option>{(assets.data?.items ?? []).map((a) => <option key={a.asset_id} value={a.asset_id}>{a.canonical_key}</option>)}</select></Field>
              <Field label="Module (active only)"><select aria-label={`Item ${i + 1} module`} value={it.module_id} onChange={(e) => upd(i, 'module_id', e.target.value)} onBlur={() => fill(i)} className={inputCls}><option value="">Select</option>{(mods.data?.items ?? []).map((m) => <option key={m.module_id} value={m.module_id}>{m.name} ({m.version})</option>)}</select></Field>
              <Field label="Input (JSON; validated against the module schema)"><textarea aria-label={`Item ${i + 1} input`} rows={2} value={it.input} onChange={(e) => upd(i, 'input', e.target.value)} className={`${inputCls} font-mono text-xs`} /></Field>
              <div className="flex items-end gap-2"><Field label="Finding id (optional)"><input aria-label={`Item ${i + 1} finding`} value={it.finding_id} onChange={(e) => upd(i, 'finding_id', e.target.value)} className={inputCls} /></Field>
                <button type="button" className={btn} onClick={() => fill(i)}>Fill input</button>{items.length > 1 && <button type="button" className="text-xs underline" onClick={() => setItems((xs) => xs.filter((_, n) => n !== i))}>Remove</button>}</div>
              {it.module_id && <InputCheck ws={ws} moduleId={it.module_id} input={it.input} />}
            </div>
          ))}
          {checks.map((c) => <p key={c} className="text-xs text-amber-700 dark:text-amber-300">{c}</p>)}
          <div className="flex gap-2"><button type="button" className={btn} onClick={() => setItems((xs) => [...xs, { asset_id: '', module_id: '', input: '', finding_id: '' }])}>Add item</button><button type="button" className="text-xs underline" onClick={() => setStep(1)}>Back</button><button type="button" className={btn} disabled={bad} onClick={() => setStep(3)}>Next</button></div>
        </div>
      )}
      {step === 3 && (
        <div className="space-y-2 text-sm">
          <p>{name} · {env} · {items.length} item(s) · campaign {(camps.data?.items ?? []).find((c) => c.campaign_id === camp)?.name}</p>
          <Table head={['#', 'Asset', 'Module', 'Input']}>{items.map((x, i) => <tr key={i}><td>{i + 1}</td><td className="text-xs">{(assets.data?.items ?? []).find((a) => a.asset_id === x.asset_id)?.canonical_key}</td><td>{x.module_id}</td><td className="font-mono text-xs">{x.input || '{}'}</td></tr>)}</Table>
          <p className="text-xs text-text-secondary">Creating the plan saves a draft. Scope, prerequisites and input are checked when you validate it.</p>
          <div className="flex items-center gap-2"><button type="button" className="text-xs underline" onClick={() => setStep(2)}>Back</button><button type="button" className={btn} disabled={create.isPending} onClick={() => create.mutate()}>Create draft plan</button></div>
        </div>
      )}
      {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
    </div>
  );
}

function PlanDrawer({ ws, id, perm, onClose }: { ws: string; id: string; perm: Perm; onClose: () => void }) {
  const qc = useQueryClient(); const [msg, setMsg] = useState<string | null>(null); const [report, setReport] = useState<PlanCheck | null>(null); const [comment, setComment] = useState('');
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'plan', id], queryFn: () => api.plan(ws, id) });
  const act = (fn: () => Promise<unknown>, after?: (r: any) => void) => () => { setMsg(null); fn().then((r) => { after?.(r); qc.invalidateQueries({ queryKey: ['vm', ws] }); refetch(); }).catch((e) => setMsg(errMsg(e))); };
  const s = data?.status; const mg = perm.has(P.manage); const rv = perm.has(P.review);
  return (
    <Drawer title={data?.name ?? 'Plan'} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !data ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-3 text-sm">
          <p>Status <St v={data.status} /> v{data.plan_version} risk <St v={data.risk} /> env {data.environment}</p>
          <p className="text-xs text-text-secondary">Created by {data.created_by}{data.submitted_by ? ` · submitted by ${data.submitted_by}` : ''}{data.decided_by ? ` · decided by ${data.decided_by}` : ''}{data.decision_comment ? ` — ${data.decision_comment}` : ''}</p>
          <Table head={['#', 'Asset', 'Module', 'Version', 'Status', 'Risk']}>{(data.items ?? []).map((i) => <tr key={i.item_id}><td>{i.seq}</td><td className="text-xs">{i.asset_id}</td><td>{i.module_id}</td><td>{i.module_version}</td><td><St v={i.status} /></td><td><St v={i.risk} /></td></tr>)}</Table>
          {(report ?? (data.validation as PlanCheck | null)) && (() => { const r = (report ?? data.validation) as any; return (
            <div className="rounded border border-veil/15 p-2"><p>Validation: <St v={r.ok ? 'validated' : 'invalid'} /> {(r.campaign_problems ?? []).join('; ')}</p>{(r.items ?? []).map((x: any) => <div key={x.item_id ?? x.seq} className="mt-1 text-xs"><b>#{x.seq} {x.module_id}</b> {x.ok ? 'ok' : <span className="text-red-700 dark:text-red-300">{x.problems.join('; ')}</span>}{x.preconditions && <PreList a={x.preconditions} />}</div>)}</div>); })()}
          <div className="flex flex-wrap items-center gap-2 border-t border-veil/15 pt-3">
            {mg && (s === 'draft' || s === 'validated' || s === 'invalid') && <button type="button" className={btn} onClick={act(() => api.validatePlan(ws, id), setReport)}>Validate</button>}
            {mg && s === 'validated' && <button type="button" className={btn} onClick={act(() => api.submitPlan(ws, id))}>Submit for approval</button>}
            {rv && s === 'submitted' && <><input aria-label="Decision comment" placeholder="comment (required to reject)" value={comment} onChange={(e) => setComment(e.target.value)} className={`${inputCls} w-56`} />
              <button type="button" className={btn} onClick={act(() => api.decidePlan(ws, id, true, comment))}>Approve</button><button type="button" className={btn} disabled={!comment.trim()} onClick={act(() => api.decidePlan(ws, id, false, comment))}>Reject</button></>}
            {mg && s === 'approved' && <button type="button" className={btn} onClick={act(() => api.executePlan(ws, id), () => setMsg(null))}>Execute approved plan</button>}
            {mg && (s === 'invalid' || s === 'rejected' || s === 'validated' || s === 'draft') && <button type="button" className={btn} onClick={act(() => api.revisePlan(ws, id))}>Revise (new version)</button>}
            {mg && s && ['draft', 'validated', 'submitted', 'approved'].includes(s) && <ReasonAction label="Cancel plan" danger={false} onSubmit={(r) => act(() => api.cancelPlan(ws, id, r))()} />}
          </div>
          {s === 'approved' && <p className="text-xs text-text-secondary">Execution re-verifies the module signature, scope and campaign authorization immediately before each item runs; a result is stored for every item, including refusals.</p>}
          {s === 'completed' && <p className="text-xs">Results are in the Results tab.</p>}
          {msg && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{msg}</p>}
        </div>
      )}
    </Drawer>
  );
}
