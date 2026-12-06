'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CAMPAIGN_PERMISSIONS as P, Campaign, campaignsApi, saveBlob } from '@/lib/api/campaigns';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Empty, ErrorBox, KV, usePermissions } from '@/components/features/platform-audit/shared';
import { Flag } from 'lucide-react';
import { ConsoleHeader, Panel, Pill, StatTile, TabRail } from '@/components/console';
import { ChainBadge, Json, Need, STATUS_TONE, Section, Short, WorkspaceSelect, btn, btnDanger, errMsg, fmt, inputCls, toUnix, useWorkspace } from './common';
import { CampaignRecords, SnapshotPanel } from './CampaignRecords';

type Tab = 'overview' | 'scope' | 'team' | 'approvals' | 'replay' | 'report';
const TABS: { id: Tab; label: string }[] = [
  { id: 'overview', label: 'Overview & lifecycle' }, { id: 'scope', label: 'Scope & rules of engagement' }, { id: 'team', label: 'Operators' },
  { id: 'approvals', label: 'Approvals' }, { id: 'replay', label: 'Timeline & replay' }, { id: 'report', label: 'Executive report' },
];

export function CampaignsApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const [sel, setSel] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('overview');
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Campaigns', sel ? 'Campaign' : 'All campaigns']}
        title="Campaign Governance"
        icon={Flag}
        subtitle="Every engagement is a campaign with an explicit scope, approved rules of engagement, named operators, a second-person approval before it can go live, a mandatory expiry and an emergency stop. Authorization is enforced by the server on every call; this screen only records and shows it. Nothing here executes tests or commands."
        pills={<Pill tone="live" dot>Enforced server-side</Pill>}
        actions={<WorkspaceSelect ws={ws} setWs={(w) => { setWs(w); setSel(null); }} list={list} />}
      />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. Create one under Workspaces first.</Empty></GlassCard> : (
        <main className="grid gap-4 lg:grid-cols-[22rem_1fr]">
          <CampaignList ws={ws} sel={sel} onSel={(id) => { setSel(id); setTab('overview'); }} />
          <div className="min-w-0 [&_table]:block [&_table]:max-w-full [&_table]:overflow-x-auto">
            {!sel ? <GlassCard><Empty>Select a campaign, or create one.</Empty></GlassCard> : (
              <>
                <TabRail ariaLabel="Campaign sections" active={tab} onChange={(id) => setTab(id as Tab)} tabs={TABS.map((t) => ({ id: t.id, label: t.label }))} />
                <CampaignDetail key={sel} ws={ws} id={sel} tab={tab} />
              </>
            )}
          </div>
        </main>
      )}
    </div>
  );
}

function CampaignList({ ws, sel, onSel }: { ws: string; sel: string | null; onSel: (id: string) => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions();
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const [f, setF] = useState({ name: '', objectives: '', expires: '' });
  const create = useMutation({
    mutationFn: () => campaignsApi.create(ws, { name: f.name, objectives: f.objectives.split('\n').map((s) => s.trim()).filter(Boolean), expires_at: toUnix(f.expires)! }),
    onSuccess: (c) => { toast('Campaign created (draft)', 'success'); qc.invalidateQueries({ queryKey: ['cg', ws, 'campaigns'] }); setF({ name: '', objectives: '', expires: '' }); onSel(c.campaign_id); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  return (
    <Panel title="Campaigns">
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !data?.items.length ? <Empty>No campaigns in this workspace yet.</Empty> : (
        <ul className="space-y-1">
          {data.items.map((c) => (
            <li key={c.campaign_id}>
              <button type="button" onClick={() => onSel(c.campaign_id)} aria-current={sel === c.campaign_id} className={`w-full rounded border px-3 py-2 text-left ${sel === c.campaign_id ? 'border-accent/60' : 'border-veil/15'}`}>
                <div className="flex items-center justify-between gap-2"><span className="font-medium">{c.name}</span><Badge tone={STATUS_TONE[c.status]}>{c.status.replace('_', ' ')}</Badge></div>
                <div className="text-xs text-text-secondary">expires {fmt(c.expires_at)}</div>
              </button>
            </li>
          ))}
        </ul>
      )}
      <Section>New campaign</Section>
      {!perm.has(P.manage) && <Need perm={P.manage} />}
      <div className="mt-2 space-y-2">
        <input aria-label="Campaign name" placeholder="Name" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} className={`${inputCls} w-full`} />
        <textarea aria-label="Objectives" placeholder="Objectives, one per line" rows={3} value={f.objectives} onChange={(e) => setF({ ...f, objectives: e.target.value })} className={`${inputCls} w-full`} />
        <label className="block text-xs text-text-secondary">Expires (required)<input aria-label="Expiry" type="datetime-local" value={f.expires} onChange={(e) => setF({ ...f, expires: e.target.value })} className={`${inputCls} mt-1 w-full`} /></label>
        <button type="button" className={btn} disabled={!perm.has(P.manage) || !f.name || !f.objectives.trim() || !f.expires || create.isPending} onClick={() => create.mutate()}>Create draft</button>
      </div>
    </Panel>
  );
}

function useAct(ws: string, id: string) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const done = (msg: string) => () => { toast(msg, 'success'); qc.invalidateQueries({ queryKey: ['cg', ws] }); };
  const fail = (e: unknown) => toast(errMsg(e), 'error');
  return { done, fail };
}

function CampaignDetail({ ws, id, tab }: { ws: string; id: string; tab: Tab }) {
  const { data: c, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'campaign', id], queryFn: () => campaignsApi.get(ws, id), refetchInterval: 15000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !c) return <ErrorBox error={error} onRetry={() => refetch()} />;
  return (
    <div className="mt-3 space-y-3">
      {c.status === 'suspended' && <div role="alert" className="rounded border border-red-400/50 bg-red-500/10 p-3 text-sm text-red-200">Suspended by {c.suspended_by} at {fmt(c.suspended_at)}: {c.suspended_reason}. All evidence ingestion and event recording for this campaign is refused until a second person approves the resume.</div>}
      {c.status === 'expired' && <div role="alert" className="rounded border border-orange-400/50 bg-orange-500/10 p-3 text-sm text-orange-200">This campaign expired at {fmt(c.expires_at)}. No further operations are accepted.</div>}
      {tab === 'overview' && <><Overview ws={ws} c={c} /><CampaignRecords ws={ws} c={c} /></>}
      {tab === 'scope' && <ScopeRoe ws={ws} c={c} />}
      {tab === 'team' && <Team ws={ws} c={c} />}
      {tab === 'approvals' && <Approvals ws={ws} c={c} />}
      {tab === 'replay' && <><ReplayTab ws={ws} c={c} /><SnapshotPanel ws={ws} c={c} /></>}
      {tab === 'report' && <ReportTab ws={ws} c={c} />}
    </div>
  );
}

function Overview({ ws, c }: { ws: string; c: Campaign }) {
  const perm = usePermissions(); const { done, fail } = useAct(ws, c.campaign_id); const id = c.campaign_id;
  const [reason, setReason] = useState(''); const [ext, setExt] = useState('');
  const useM = (fn: () => Promise<unknown>, msg: string) => useMutation({ mutationFn: fn, onSuccess: done(msg), onError: fail });
  const reqAct = useM(() => campaignsApi.requestActivation(ws, id), 'Activation requested: waiting for an approver');
  const act = useM(() => campaignsApi.activate(ws, id), 'Campaign is active');
  const susp = useM(() => campaignsApi.suspend(ws, id, reason), 'Campaign suspended');
  const resume = useM(() => campaignsApi.requestResume(ws, id, reason), 'Resume requested: waiting for an approver');
  const comp = useM(() => campaignsApi.complete(ws, id), 'Campaign completed');
  const canc = useM(() => campaignsApi.cancel(ws, id, reason), 'Campaign cancelled');
  const extend = useM(() => campaignsApi.requestExtension(ws, id, toUnix(ext)!, reason), 'Extension requested');
  const mg = perm.has(P.manage);
  const pend = c.approvals.filter((a) => a.status === 'pending').length;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4">
        <StatTile label="Status" value={c.status.replace('_', ' ')} />
        <StatTile label="In-scope rules" value={c.scope.filter((s) => s.kind === 'include').length} />
        <StatTile label="Operators" value={c.members.length} />
        <StatTile label="Pending approvals" value={pend} />
      </div>
      <Panel title={c.name}>
        <KV label="Objectives"><ul className="list-disc pl-5">{c.objectives.map((o) => <li key={o}>{o}</li>)}</ul></KV>
        <KV label="Starts">{fmt(c.starts_at)}</KV><KV label="Expires">{fmt(c.expires_at)}</KV><KV label="Created">{fmt(c.created_at)} by {c.created_by}</KV>
        <KV label="Campaign ID"><span className="font-mono text-xs">{c.campaign_id}</span></KV>
      </Panel>
      <Panel title="Lifecycle actions" subtitle="Every transition is checked by the server against your campaign role, the current status and the approvals on record.">
        {!mg && <Need perm={P.manage} />}
        <input aria-label="Reason or justification" placeholder="Reason / justification (needed for suspend, resume, extension, cancel)" value={reason} onChange={(e) => setReason(e.target.value)} className={`${inputCls} mb-2 w-full`} />
        <div className="flex flex-wrap items-center gap-2">
          {c.status === 'draft' && <button type="button" className={btn} disabled={!mg} onClick={() => reqAct.mutate()}>Request activation</button>}
          {c.status === 'approved' && <button type="button" className={btn} disabled={!mg} onClick={() => act.mutate()}>Activate</button>}
          {['active', 'approved', 'pending_approval'].includes(c.status) && <button type="button" className={btnDanger} disabled={!mg || !reason.trim()} onClick={() => susp.mutate()}>Emergency suspend</button>}
          {c.status === 'suspended' && <button type="button" className={btn} disabled={!mg || !reason.trim()} onClick={() => resume.mutate()}>Request resume</button>}
          {['active', 'suspended'].includes(c.status) && <button type="button" className={btn} disabled={!mg} onClick={() => comp.mutate()}>Complete</button>}
          {['draft', 'pending_approval', 'approved', 'active', 'suspended'].includes(c.status) && <button type="button" className={btnDanger} disabled={!mg || !reason.trim()} onClick={() => canc.mutate()}>Cancel campaign</button>}
        </div>
        {['approved', 'active', 'suspended'].includes(c.status) && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-sm"><span className="text-text-secondary">Extend expiry to</span>
            <input aria-label="New expiry" type="datetime-local" value={ext} onChange={(e) => setExt(e.target.value)} className={inputCls} />
            <button type="button" className={btn} disabled={!mg || !ext || !reason.trim()} onClick={() => extend.mutate()}>Request extension</button></div>
        )}
      </Panel>
    </>
  );
}

// Mirrors ACTIONS in siorf/campaigns/governance.py (the server rejects anything else).
const ROE_ACTIONS = [['web_scan', 'Web scans'], ['recon', 'Recon'], ['network_discovery', 'Network discovery'], ['scanner_module', 'Scanner modules'], ['purple_team', 'Purple team runs'], ['validation', 'Validation modules'], ['agent_diagnostics', 'Agent diagnostics']] as const;

function ScopeRoe({ ws, c }: { ws: string; c: Campaign }) {
  const perm = usePermissions(); const { done, fail } = useAct(ws, c.campaign_id); const id = c.campaign_id; const toast = useUIStore((s) => s.addToast);
  const [item, setItem] = useState({ kind: 'include', target_type: 'domain', value: '' });
  const [target, setTarget] = useState(''); const [roe, setRoe] = useState(JSON.stringify({ forbidden_actions: ['denial_of_service'], required_approvals: 1, notes: '' }, null, 2));
  const [allowed, setAllowed] = useState<string[]>([]);
  const add = useMutation({ mutationFn: () => campaignsApi.changeScope(ws, id, [item], [], 'scope update'), onSuccess: (r: any) => { done(r?.pending_approval ? 'Scope change needs approval (campaign is live)' : 'Scope updated')(); setItem({ ...item, value: '' }); }, onError: fail });
  const rm = useMutation({ mutationFn: (sid: string) => campaignsApi.changeScope(ws, id, [], [sid], 'removed'), onSuccess: (r: any) => done(r?.pending_approval ? 'Removal needs approval' : 'Scope item removed')(), onError: fail });
  const chk = useMutation({ mutationFn: () => campaignsApi.checkScope(ws, id, target), onSuccess: (r) => toast(`${r.in_scope ? 'IN SCOPE' : 'OUT OF SCOPE'}: ${r.reason}`, r.in_scope ? 'success' : 'warning'), onError: fail });
  const prop = useMutation({ mutationFn: () => campaignsApi.proposeRoe(ws, id, { ...JSON.parse(roe), allowed_actions: allowed }), onSuccess: () => done('Rules of engagement proposed')(), onError: (e) => toast(e instanceof SyntaxError ? 'Rules must be valid JSON' : errMsg(e), 'error') });
  const mg = perm.has(P.manage); const live = ['active', 'suspended'].includes(c.status);
  return (
    <>
      <Panel title="Assessment scope" subtitle="Default deny: a target is in scope only if an include rule matches and no exclude rule does.">
        {live && <p className="mb-2 text-xs text-amber-300">The campaign is live, so scope changes are requests that a second person must approve.</p>}
        <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Rule</th><th>Type</th><th>Value</th><th>Added</th><th /></tr></thead>
          <tbody>{c.scope.map((s) => <tr key={s.scope_id}><td><Badge tone={s.kind === 'include' ? 'text-emerald-300 border-emerald-400/40' : 'text-red-300 border-red-400/40'}>{s.kind}</Badge></td><td>{s.target_type}</td><td className="font-mono text-xs">{s.value}</td><td className="text-xs">{s.added_by}</td>
            <td><button type="button" className="text-red-300 underline disabled:opacity-40" disabled={!mg} onClick={() => rm.mutate(s.scope_id)}>Remove</button></td></tr>)}</tbody></table>
        {!c.scope.length && <Empty>No scope defined yet.</Empty>}
        <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
          <select aria-label="Rule kind" value={item.kind} onChange={(e) => setItem({ ...item, kind: e.target.value })} className={inputCls}><option>include</option><option>exclude</option></select>
          <select aria-label="Target type" value={item.target_type} onChange={(e) => setItem({ ...item, target_type: e.target.value })} className={inputCls}>{['domain', 'url', 'ip', 'cidr', 'asset'].map((t) => <option key={t}>{t}</option>)}</select>
          <input aria-label="Scope value" placeholder="example.com / 10.0.0.0/24 / https://app.example.com/api" value={item.value} onChange={(e) => setItem({ ...item, value: e.target.value })} className={`${inputCls} w-80`} />
          <button type="button" className={btn} disabled={!mg || !item.value || add.isPending} onClick={() => add.mutate()}>Add</button>
        </div>
        <Section>Check a target against the scope</Section>
        <div className="mt-2 flex gap-2"><input aria-label="Target to check" placeholder="https://www.example.com/login" value={target} onChange={(e) => setTarget(e.target.value)} className={`${inputCls} w-96`} /><button type="button" className={btn} disabled={!target || chk.isPending} onClick={() => chk.mutate()}>Check</button></div>
        <p className="mt-1 text-xs text-text-secondary">Checks made by campaign members are written to the campaign audit trail.</p>
      </Panel>
      <Panel title="Rules of engagement">
        {c.roe.length ? c.roe.map((r) => (
          <div key={r.roe_id} className="mb-2 rounded border border-veil/15 p-2"><div className="flex items-center gap-2 text-sm"><b>Version {r.version}</b><Badge tone={r.status === 'approved' ? STATUS_TONE.active : STATUS_TONE.draft}>{r.status}</Badge><span className="text-xs text-text-secondary">by {r.proposed_by} · digest <Short v={r.digest} /></span></div><Json value={r.rules} /></div>
        )) : <Empty>No rules of engagement proposed yet.</Empty>}
        <Section>Propose {live ? 'a change (needs approval)' : 'rules'}</Section>
        <fieldset className="mt-2 flex flex-wrap gap-3 text-sm"><legend className="text-text-secondary">Allowed actions (at least one)</legend>
          {ROE_ACTIONS.map(([value, label]) => <label key={value} className="flex items-center gap-1"><input type="checkbox" checked={allowed.includes(value)} onChange={(e) => setAllowed(e.target.checked ? [...allowed, value] : allowed.filter((a) => a !== value))} />{label}</label>)}
        </fieldset>
        <textarea aria-label="Rules of engagement JSON" rows={8} value={roe} onChange={(e) => setRoe(e.target.value)} className={`${inputCls} mt-2 w-full font-mono text-xs`} />
        <p className="text-xs text-text-secondary">Allowed actions are enforced when a run starts. Other keys: forbidden_actions, testing_windows, max_rate_per_min, notification_contacts, required_approvals (1-5), data_handling, notes.</p>
        <button type="button" className={`${btn} mt-2`} disabled={!mg || !allowed.length || prop.isPending} onClick={() => prop.mutate()}>Propose</button>
      </Panel>
    </>
  );
}

function Team({ ws, c }: { ws: string; c: Campaign }) {
  const perm = usePermissions(); const { done, fail } = useAct(ws, c.campaign_id); const id = c.campaign_id;
  const [m, setM] = useState({ user_id: '', op_role: 'operator' });
  const add = useMutation({ mutationFn: () => campaignsApi.addMember(ws, id, m.user_id, m.op_role), onSuccess: () => { done('Operator added')(); setM({ ...m, user_id: '' }); }, onError: fail });
  const rm = useMutation({ mutationFn: (u: string) => campaignsApi.removeMember(ws, id, u), onSuccess: done('Operator removed'), onError: fail });
  const mg = perm.has(P.manage);
  return (
    <Panel title="Operators and campaign roles" subtitle="lead: manage · operator: record evidence and events · approver: vote on requests (never on their own) · observer: read only">
      <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>User</th><th>Role</th><th>Added by</th><th>When</th><th /></tr></thead>
        <tbody>{c.members.map((x) => <tr key={x.user_id}><td>{x.user_id}</td><td><Badge>{x.op_role}</Badge></td><td>{x.added_by}</td><td className="text-xs">{fmt(x.added_at)}</td><td><button type="button" className="text-red-300 underline disabled:opacity-40" disabled={!mg} onClick={() => rm.mutate(x.user_id)}>Remove</button></td></tr>)}</tbody></table>
      <div className="mt-3 flex flex-wrap gap-2 text-sm">
        <input aria-label="User id" placeholder="user id (must be a workspace member)" value={m.user_id} onChange={(e) => setM({ ...m, user_id: e.target.value })} className={`${inputCls} w-80`} />
        <select aria-label="Campaign role" value={m.op_role} onChange={(e) => setM({ ...m, op_role: e.target.value })} className={inputCls}>{['lead', 'operator', 'approver', 'observer'].map((r) => <option key={r}>{r}</option>)}</select>
        <button type="button" className={btn} disabled={!mg || !m.user_id || add.isPending} onClick={() => add.mutate()}>Add / change role</button>
      </div>
    </Panel>
  );
}

function Approvals({ ws, c }: { ws: string; c: Campaign }) {
  const perm = usePermissions(); const { done, fail } = useAct(ws, c.campaign_id); const [comment, setComment] = useState('');
  const vote = useMutation({ mutationFn: (v: { id: string; d: 'approve' | 'reject' }) => campaignsApi.vote(ws, v.id, v.d, comment), onSuccess: done('Vote recorded'), onError: fail });
  return (
    <Panel title="Approval workflow" subtitle="Activation, live scope changes, rules changes, extensions and resuming a suspended campaign each need approval from someone other than the requester.">
      {!perm.has(P.approve) && <Need perm={P.approve} />}
      {!c.approvals.length ? <Empty>No approval requests yet.</Empty> : c.approvals.slice().reverse().map((a) => (
        <div key={a.approval_id} className="mb-3 rounded border border-veil/15 p-3">
          <div className="flex flex-wrap items-center gap-2 text-sm"><b>{a.kind.replace('_', ' ')}</b><Badge tone={a.status === 'approved' ? STATUS_TONE.active : a.status === 'pending' ? STATUS_TONE.pending_approval : STATUS_TONE.suspended}>{a.status}</Badge>
            <span className="text-xs text-text-secondary">requested by {a.requested_by} · {fmt(a.created_at)} · needs {a.required_approvals} approval(s)</span></div>
          <Json value={a.subject} />
          <ul className="mt-1 text-xs">{a.votes.map((v) => <li key={v.voter}>{v.voter}: <b>{v.decision}</b> {v.comment ? `- ${v.comment}` : ''} <span className="text-text-secondary">({fmt(v.created_at)})</span></li>)}</ul>
          {a.status === 'pending' && (
            <div className="mt-2 flex flex-wrap gap-2"><input aria-label="Comment" placeholder="Comment" value={comment} onChange={(e) => setComment(e.target.value)} className={`${inputCls} w-72`} />
              <button type="button" className={btn} disabled={!perm.has(P.approve) || vote.isPending} onClick={() => vote.mutate({ id: a.approval_id, d: 'approve' })}>Approve</button>
              <button type="button" className={btnDanger} disabled={!perm.has(P.approve) || vote.isPending} onClick={() => vote.mutate({ id: a.approval_id, d: 'reject' })}>Reject</button></div>
          )}
        </div>
      ))}
    </Panel>
  );
}

function ReplayTab({ ws, c }: { ws: string; c: Campaign }) {
  const id = c.campaign_id; const [until, setUntil] = useState<number | undefined>(undefined); const [cmp, setCmp] = useState({ a: '1', b: '' });
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'replay', id, until], queryFn: () => campaignsApi.replay(ws, id, until) });
  const diff = useMutation({ mutationFn: () => campaignsApi.compare(ws, id, Number(cmp.a), Number(cmp.b || data?.events_total || 0)) });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  return (
    <>
      <Panel title="Replay integrity" subtitle="Rebuilt only from the recorded, hash-chained event log. Replay reads data; it never re-runs a test, agent command or action.">
        <div className="flex flex-wrap items-center gap-2"><ChainBadge check={data.integrity} label="Event chain" />
          <Badge tone={data.deterministic ? STATUS_TONE.passed : STATUS_TONE.FAILED}>{data.deterministic ? 'Deterministic: two folds gave the same state' : 'NON-DETERMINISTIC'}</Badge>
          {data.consistent_with_live !== undefined && <Badge tone={data.consistent_with_live ? STATUS_TONE.passed : STATUS_TONE.FAILED}>{data.consistent_with_live ? 'Matches live campaign tables' : `DRIFT from live tables (${data.drift_vs_live?.length})`}</Badge>}
          <Badge tone={data.evidence_association.ok ? STATUS_TONE.passed : STATUS_TONE.FAILED}>Evidence links {data.evidence_association.ok ? 'consistent' : 'MISMATCH'} · {data.evidence_association.checked}</Badge>
          <span className="text-xs text-text-secondary">state digest <Short v={data.state_digest} /></span></div>
        {data.drift_vs_live && data.drift_vs_live.length > 0 && <Json value={data.drift_vs_live} />}
      </Panel>
      <Panel title="Historical snapshot" aside={<span className="text-xs text-text-secondary">{data.historical ? `showing state as of event #${data.as_of_seq} of ${data.events_total}` : `current state · ${data.events_total} events`}</span>}>
        <div className="mb-2 flex items-center gap-2 text-sm"><input aria-label="Snapshot sequence" type="range" min={1} max={data.events_total} value={until ?? data.events_total} onChange={(e) => setUntil(Number(e.target.value) === data.events_total ? undefined : Number(e.target.value))} className="w-72" />
          <button type="button" className={btn} onClick={() => setUntil(undefined)}>Latest</button></div>
        <div className="grid gap-2 sm:grid-cols-3"><KV label="Status"><Badge tone={STATUS_TONE[data.state.status]}>{data.state.status}</Badge></KV><KV label="Scope rules">{Object.keys(data.state.scope).length}</KV><KV label="Operators">{Object.keys(data.state.members).length}</KV>
          <KV label="Evidence attached">{data.state.evidence.length}</KV><KV label="Findings linked">{data.state.findings.length}</KV><KV label="Observations">{data.state.notes}</KV></div>
      </Panel>
      <Panel title="Timeline">
        <div className="max-h-96 overflow-auto"><table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>#</th><th>When</th><th>Event</th><th>Actor</th><th>Correlation</th></tr></thead>
          <tbody>{(data.timeline ?? []).map((e) => <tr key={e.seq} className={until === e.seq ? 'bg-accent/10' : ''}><td>{e.seq}</td><td className="text-xs">{fmt(e.at)}</td><td><span className="font-mono text-xs">{e.type}</span><div className="text-xs text-text-secondary">{e.summary}</div>{e.evidence.map((x) => <div key={x.sha256} className="text-xs">evidence <Short v={x.sha256} /></div>)}</td><td>{e.actor}</td><td><Short v={e.correlation_id} n={8} /></td></tr>)}</tbody></table></div>
      </Panel>
      <Panel title="Compare two points in time">
        <div className="flex flex-wrap items-center gap-2 text-sm"><span>Event #</span><input aria-label="From event" type="number" min={0} value={cmp.a} onChange={(e) => setCmp({ ...cmp, a: e.target.value })} className={`${inputCls} w-24`} /><span>vs #</span>
          <input aria-label="To event" type="number" min={0} placeholder={String(data.events_total)} value={cmp.b} onChange={(e) => setCmp({ ...cmp, b: e.target.value })} className={`${inputCls} w-24`} />
          <button type="button" className={btn} onClick={() => diff.mutate()}>Compare</button></div>
        {diff.data && <div className="mt-2 text-sm">{diff.data.identical ? <Badge tone={STATUS_TONE.passed}>identical state</Badge> : <>{diff.data.differences.length} difference(s); {diff.data.events_between.length} event(s) between.<Json value={diff.data.differences} /></>}</div>}
      </Panel>
      <AuditTrailPanel key={JSON.stringify([ws, id])} ws={ws} id={id} />
    </>
  );
}

const AUDIT_FILTERS = { actor: 'Actor ID', event_type: 'Event type', correlation_id: 'Correlation ID' } as const;
type AuditFilter = keyof typeof AUDIT_FILTERS;

function AuditTrailPanel({ ws, id }: { ws: string; id: string }) {
  const [filters, setFilters] = useState<Partial<Record<AuditFilter, string>>>({});
  const [cursors, setCursors] = useState([0]);
  const params = { ...filters, after_seq: cursors[cursors.length - 1], limit: 50 };
  const audit = useQuery({
    queryKey: ['cg', ws, 'audit', id, params],
    queryFn: () => campaignsApi.auditTrail(ws, id, params),
  });
  const page = audit.data;
  const next = page?.next_after_seq;

  return (
    <Panel title="Audit trail" aside={page && <ChainBadge check={page.integrity} label="Full campaign chain" />}>
      <form className="mb-3 flex flex-wrap items-end gap-2" onSubmit={(event) => {
        event.preventDefault();
        const form = new FormData(event.currentTarget);
        const values = Object.fromEntries(
          Object.keys(AUDIT_FILTERS).map((name) => [name, String(form.get(name) ?? '').trim() || undefined]),
        );
        setFilters(values);
        setCursors([0]);
      }}>
        {Object.entries(AUDIT_FILTERS).map(([name, label]) => (
          <label key={name} className="grid gap-1 text-xs">
            {label}
            <input name={name} className={inputCls} maxLength={name === 'event_type' ? 80 : 128} />
          </label>
        ))}
        <button className={btn} type="submit">Filter</button>
      </form>
      {audit.isLoading ? <LoadingSpinner /> : audit.error ? <ErrorBox error={audit.error} onRetry={() => audit.refetch()} /> : page && (
        <>
          {page.events.length === 0 ? <Empty>No audit events match these filters.</Empty> : (
            <div className="overflow-auto">
              <table className="w-full text-xs">
                <thead><tr className="text-left text-text-secondary"><th>Sequence</th><th>Time</th><th>Event</th><th>Actor</th><th>Correlation ID</th><th>Hash</th></tr></thead>
                <tbody>
                  {page.events.map((event) => (
                    <tr key={event.event_id}>
                      <td>{event.seq}</td>
                      <td>{fmt(event.occurred_at)}</td>
                      <td><details><summary className="cursor-pointer font-mono">{event.event_type}</summary><Json value={event.payload} /></details></td>
                      <td>{event.actor}</td>
                      <td className="font-mono">{event.correlation_id}</td>
                      <td><Short v={event.entry_hash} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3 flex flex-wrap gap-2">
            <button className={btn} type="button" disabled={cursors.length === 1} onClick={() => setCursors(cursors.slice(0, -1))}>Previous</button>
            <button className={btn} type="button" disabled={next == null} onClick={() => { if (next != null) setCursors([...cursors, next]); }}>Next</button>
            <button className={btn} type="button" disabled={!page.events.length} onClick={() => {
              const payload = { workspace_id: ws, campaign_id: id, filters: params, ...page };
              saveBlob(new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }), 'campaign-audit-page.json');
            }}>Download page</button>
          </div>
        </>
      )}
    </Panel>
  );
}

function ReportTab({ ws, c }: { ws: string; c: Campaign }) {
  const perm = usePermissions(); const toast = useUIStore((s) => s.addToast); const id = c.campaign_id;
  const { data, isFetching, error, refetch } = useQuery({ queryKey: ['cg', ws, 'report', id], queryFn: () => campaignsApi.report(ws, id), enabled: false });
  const pdf = useMutation({ mutationFn: () => campaignsApi.reportPdf(ws, id), onSuccess: (b) => saveBlob(b, `campaign-report-${id.slice(0, 8)}.pdf`), onError: (e) => toast(errMsg(e), 'error') });
  const history = useQuery({ queryKey: ['cg', ws, 'report-history', id], queryFn: () => campaignsApi.reportHistory(ws, id) });
  const r: any = data;
  return (
    <Panel title="Executive report" subtitle="Built only from recorded data. Findings count as validated only when verified; nothing is estimated or generated.">
      {!perm.has(P.evidenceExport) && <Need perm={P.evidenceExport} />}
      <div className="flex flex-wrap gap-2"><button type="button" className={btn} disabled={!perm.has(P.evidenceExport) || isFetching} onClick={() => refetch().then(() => history.refetch())}>{isFetching ? 'Building…' : 'Generate report'}</button>
        <button type="button" className={btn} disabled={!perm.has(P.evidenceExport) || pdf.isPending} onClick={() => pdf.mutate()}>Download PDF</button>
        <button type="button" className={btn} disabled={!r} onClick={() => saveBlob(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }), `campaign-report-${id.slice(0, 8)}.json`)}>Download JSON</button></div>
      {error ? <ErrorBox error={error} /> : null}
      <Section>Report history ({history.data?.total ?? 0})</Section>
      {history.data?.items.length ? (
        <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Generated</th><th>By</th><th>Digest</th><th></th></tr></thead>
          <tbody>{history.data.items.map((h) => (
            <tr key={h.report_id}>
              <td>{fmt(h.generated_at)}</td><td>{h.generated_by}</td><td><Short v={h.digest_sha256} n={16} /></td>
              <td className="flex gap-2">
                <button type="button" className={btn} onClick={() => campaignsApi.storedReport(ws, id, h.report_id).then((b) => saveBlob(new Blob([JSON.stringify(b, null, 2)], { type: 'application/json' }), `campaign-report-${h.report_id.slice(0, 8)}.json`))}>JSON</button>
                <button type="button" className={btn} onClick={() => campaignsApi.storedReportPdf(ws, id, h.report_id).then((b) => saveBlob(b, `campaign-report-${h.report_id.slice(0, 8)}.pdf`))}>PDF</button>
              </td>
            </tr>
          ))}</tbody>
        </table>
      ) : <Empty>No report has been generated yet for this campaign.</Empty>}
      {r && (
        <div className="mt-3 space-y-3 text-sm">
          <div className="text-xs text-text-secondary">Report digest <Short v={r.digest_sha256} n={20} /> · generated {fmt(r.generated_at)}</div>
          <div className="grid gap-3 sm:grid-cols-4"><StatTile label="Validated findings" value={r.risk_distribution.validated_total} /><StatTile label="Linked findings" value={r.risk_distribution.linked_total} /><StatTile label="Open validated" value={r.risk_distribution.open_validated} /><StatTile label="Outstanding risks" value={r.outstanding_risks.length} /></div>
          <KV label="Severity (validated)">{Object.entries(r.risk_distribution.validated_by_severity).map(([k, v]) => <span key={k} className="mr-2">{k}: <b>{String(v)}</b></span>)}</KV>
          <Section>Validated findings and evidence</Section>
          {r.validated_findings.length ? <table className="w-full"><thead><tr className="text-left text-text-secondary"><th>Severity</th><th>Finding</th><th>Asset</th><th>Evidence</th></tr></thead><tbody>{r.validated_findings.map((f: any) => <tr key={f.finding_id}><td>{f.severity}</td><td>{f.title}</td><td>{f.asset}{f.asset_criticality ? ` (${f.asset_criticality})` : ''}</td><td>{f.evidence.length ? f.evidence.map((e: any) => <div key={e.sha256 + e.version} className="text-xs">{e.name} v{e.version} <Short v={e.sha256} /> {e.integrity_verified_now ? '✓' : <b className="text-red-300">INTEGRITY FAILED</b>}</div>) : <span className="text-text-secondary">none attached</span>}</td></tr>)}</tbody></table> : <Empty>No validated findings are linked to this campaign.</Empty>}
          <Section>Attack paths</Section><p>{r.attack_path_analysis.available ? (r.attack_path_analysis.note ?? `${r.attack_path_analysis.paths.length} path(s) reference campaign findings`) : r.attack_path_analysis.reason}</p>
          <Section>Business impact</Section><p className="text-text-secondary">{r.business_impact.method}</p><p>Validated findings on critical/high-criticality assets: <b>{r.business_impact.validated_findings_on_critical_or_high_criticality_assets}</b>. Assets with no recorded criticality: {r.business_impact.assets_without_recorded_criticality.join(', ') || 'none'}.</p>
          <Section>Operations and detection</Section>
          {r.operations_and_detection && (
            <div className="grid gap-3 sm:grid-cols-2">
              {([['c2_operations', 'C2 operations administration (4B)'], ['module_validation', 'Validation module runs (4C)'], ['agent_fleet_execution', 'Agent fleet task execution (5)'], ['detection_validation', 'Purple-team detection (6)']] as const).map(([key, label]) => {
                const b: any = r.operations_and_detection[key];
                return (
                  <div key={key} className="rounded border border-border p-2 text-xs">
                    <div className="mb-1 font-medium text-text-primary">{label}</div>
                    {!b || !b.available ? <p className="text-text-secondary">{b?.reason ?? 'unavailable'}</p> : (
                      <div className="space-y-1 text-text-secondary">
                        {Object.entries(b).filter(([k]) => k !== 'available' && k !== 'note').map(([k, v]) => (
                          <div key={k}>{k.replace(/_/g, ' ')}: <b className="text-text-primary">{Array.isArray(v) ? v.length : typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          <Section>Outstanding risks</Section>
          {r.outstanding_risks.length ? <ul className="list-disc pl-5">{r.outstanding_risks.map((o: any, i: number) => <li key={i}><Badge>{o.kind}</Badge> {o.text}</li>)}</ul> : <p>None recorded.</p>}
          <Section>Limitations</Section><ul className="list-disc pl-5 text-xs text-text-secondary">{r.limitations.map((l: string) => <li key={l}>{l}</li>)}</ul>
        </div>
      )}
    </Panel>
  );
}
