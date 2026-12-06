'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { AgentTask, OPS_PERMISSIONS as P, PRIVILEGED_TASK_COMMANDS, TASK_COMMAND_TYPES, opsApi } from '@/lib/api/redteam-ops';
import { useUIStore } from '@/lib/store/uiStore';
import { Need, fmt } from '@/components/features/campaigns/common';
import { Field, Pager, ReasonAction, St, Table, btn, canOperate, errMsg, inputCls } from './ui';

type Perm = { has: (p: string) => boolean };
const LIMIT = 15;
const LIVE = ['QUEUED', 'DISPATCHED'];

export function TasksTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast);
  const [status, setStatus] = useState(''); const [offset, setOffset] = useState(0);
  const [f, setF] = useState({ agent_id: '', command_type: 'sysinfo' as string, command: '', ttl_seconds: '3600' });
  const agents = useQuery({ queryKey: ['ro', ws, 'agents-for-tasks'], queryFn: () => opsApi.agents(ws, { status: 'enrolled', limit: 200 }) });
  const list = useQuery({ queryKey: ['ro', ws, 'tasks', status, offset], queryFn: () => opsApi.tasks(ws, { status: status || undefined, limit: LIMIT, offset }), refetchInterval: 10000 });
  const warnings = useQuery({ queryKey: ['ro', ws, 'tasks', 'scope-warnings'], queryFn: () => opsApi.audit(ws, { event_type: 'task.scope_warning', limit: 10 }), refetchInterval: 15000 });
  const admin = perm.has(P.admin); const op = canOperate(perm);
  const privileged = PRIVILEGED_TASK_COMMANDS.has(f.command_type);
  const canQueue = privileged ? admin : op;

  const queue = useMutation({
    mutationFn: () => opsApi.queueTask(ws, f.agent_id, { command_type: f.command_type, command: f.command.trim() || undefined, ttl_seconds: Number(f.ttl_seconds) }),
    onSuccess: () => { setF({ ...f, command: '' }); qc.invalidateQueries({ queryKey: ['ro', ws, 'tasks'] }); toast('Task queued; it is delivered on the agent\'s next heartbeat.', 'success'); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const cancel = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => opsApi.cancelTask(ws, id, reason),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['ro', ws, 'tasks'] }), onError: (e) => toast(errMsg(e), 'error'),
  });

  return (
    <>
      {!!warnings.data?.items.length && (
        <Panel title="Governance warnings" aside={<span>{warnings.data.total}</span>} subtitle="A tasked agent's own asset left the campaign's declared scope. This is recorded, never blocking (the operator is trusted to choose the right target); review these to see who ran a task outside the declared scope and why.">
          <ul className="space-y-1 text-xs">
            {warnings.data.items.map((e) => (
              <li key={e.seq} className="rounded border border-amber-400/30 p-2"><span className="text-text-secondary">{fmt(e.occurred_at)}</span> · <b>{e.actor}</b> tasked agent <span className="font-mono">{(e.resource_id ?? '').slice(0, 8)}…</span> · {String(e.payload?.reason ?? '')}</li>
            ))}
          </ul>
        </Panel>
      )}
      <Panel title="Queue a task" subtitle="Delivered only through the agent's own signed heartbeat (never pushed directly). Privileged command types (shell_exec, custom) can run arbitrary code on the asset and require agents:admin; the others are fixed, bounded diagnostics. Every step is a hash-chained audit event.">
        {!op && <Need perm={P.operate} />}
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="Enrolled agent">
            <select aria-label="Target agent" className={inputCls} value={f.agent_id} onChange={(e) => setF({ ...f, agent_id: e.target.value })}>
              <option value="">select…</option>
              {(agents.data?.items ?? []).map((a) => <option key={a.agent_id} value={a.agent_id}>{a.agent_name} ({a.health.state})</option>)}
            </select>
          </Field>
          <Field label="Command type">
            <select aria-label="Command type" className={inputCls} value={f.command_type} onChange={(e) => setF({ ...f, command_type: e.target.value })}>
              {TASK_COMMAND_TYPES.map((c) => <option key={c} value={c}>{c}{PRIVILEGED_TASK_COMMANDS.has(c) ? ' (admin)' : ''}</option>)}
            </select>
          </Field>
          <Field label="Command / parameter (optional)"><input aria-label="Command" className={inputCls} value={f.command} onChange={(e) => setF({ ...f, command: e.target.value })} /></Field>
          <Field label="Expires after">
            <select aria-label="Task TTL" className={inputCls} value={f.ttl_seconds} onChange={(e) => setF({ ...f, ttl_seconds: e.target.value })}>
              {[['300', '5 minutes'], ['3600', '1 hour'], ['21600', '6 hours'], ['86400', '24 hours']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </Field>
        </div>
        {privileged && !admin && <p className="mt-2 text-xs text-amber-300">This command type can run arbitrary code on the asset and needs the agents:admin permission, not just agents:operate.</p>}
        <button type="button" className={`${btn} mt-3`} disabled={!canQueue || !f.agent_id || queue.isPending} onClick={() => queue.mutate()}>Queue task</button>
      </Panel>
      <Panel title="Tasks" aside={<span>{list.data?.total ?? 0} tasks</span>}>
        <select aria-label="Filter task status" className={`${inputCls} mb-3 text-sm`} value={status} onChange={(e) => { setStatus(e.target.value); setOffset(0); }}>
          <option value="">all</option>{['QUEUED', 'DISPATCHED', 'COMPLETED', 'FAILED', 'CANCELLED', 'EXPIRED'].map((x) => <option key={x}>{x}</option>)}
        </select>
        {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !list.data?.items.length ? <Empty>No tasks queued yet.</Empty> : (
          <>
            <Table head={['Status', 'Command', 'Agent', 'Issued by', 'Queued', 'Dispatched', 'Completed', '']}>
              {list.data.items.map((t) => <TaskRow key={t.task_id} t={t} admin={admin} onCancel={(reason) => cancel.mutate({ id: t.task_id, reason })} />)}
            </Table>
            <Pager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
          </>
        )}
      </Panel>
    </>
  );
}

function TaskRow({ t, admin, onCancel }: { t: AgentTask; admin: boolean; onCancel: (reason: string) => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <tr>
        <td><St v={t.status} /></td>
        <td>{t.command_type}{t.command ? <div className="text-xs text-text-secondary">{t.command}</div> : null}</td>
        <td className="font-mono text-xs">{t.agent_id.slice(0, 8)}…</td>
        <td className="text-xs">{t.issued_by}</td>
        <td className="text-xs">{fmt(t.created_at)}</td>
        <td className="text-xs">{fmt(t.dispatched_at)}</td>
        <td className="text-xs">{fmt(t.completed_at)}</td>
        <td className="whitespace-nowrap">
          {(t.result || t.error) && <button type="button" className="text-accent underline" onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Result'}</button>}
          {LIVE.includes(t.status) && <span className="ml-2"><ReasonAction label="Cancel" disabled={!admin} onSubmit={onCancel} /></span>}
        </td>
      </tr>
      {open && (
        <tr><td colSpan={8} className="text-xs text-text-secondary">
          {t.error && <p className="text-red-300">{t.error}</p>}
          {t.result && <pre className="whitespace-pre-wrap break-all">{JSON.stringify(t.result, null, 2)}</pre>}
        </td></tr>
      )}
    </>
  );
}
