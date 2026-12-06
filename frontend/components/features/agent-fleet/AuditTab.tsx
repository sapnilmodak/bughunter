'use client';

import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { fleetApi as api } from '@/lib/api/agent-fleet';
import { Field, Json, Pager, St, Table, btn, errMsg, inputCls, short } from './ui';

/** Audit trail: enrollment, policy, diagnostic, update and revocation events from the one hash-chained operations log. */
export function AuditTab({ ws }: { ws: string }) {
  const [type, setType] = useState(''); const [agent, setAgent] = useState(''); const [offset, setOffset] = useState(0); const [sel, setSel] = useState<number | null>(null);
  const [verify, setVerify] = useState<{ ok: boolean; checked: number; reason: string | null; first_bad_seq: number | null } | null>(null); const [vmsg, setVmsg] = useState<string | null>(null);
  const list = useQuery({ queryKey: ['af', ws, 'audit', type, agent, offset], queryFn: () => api.audit(ws, { event_type: type || undefined, agent_id: agent || undefined, limit: 50, offset }), refetchInterval: 30000 });
  const run = async () => { try { setVerify(await api.verifyAudit(ws)); setVmsg(null); } catch (e) { setVerify(null); setVmsg(errMsg(e)); } };
  const ev = list.data?.items.find((e) => e.seq === sel);
  return (
    <Panel title="Fleet audit trail" subtitle="Every enrollment, policy, capability, diagnostic, update and revocation decision, hash-chained so removal or alteration is detectable.">
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <Field label="Event type prefix"><input aria-label="Audit event type" value={type} onChange={(e) => { setType(e.target.value); setOffset(0); }} placeholder="fleet.diagnostic" className={inputCls} /></Field>
        <Field label="Agent id"><input aria-label="Audit agent id" value={agent} onChange={(e) => { setAgent(e.target.value); setOffset(0); }} className={`${inputCls} font-mono text-xs`} /></Field>
        <button type="button" className={btn} onClick={run}>Verify audit chain</button>
        {verify && <span role="status" className="text-sm"><St v={verify.ok ? 'ok' : 'failed'} /> {verify.ok ? `${verify.checked} events, chain intact` : `broken at #${verify.first_bad_seq}: ${verify.reason}`}</span>}
        {vmsg && <span role="alert" className="text-sm text-red-700 dark:text-red-300">{vmsg}</span>}
      </div>
      {list.isLoading ? <LoadingSpinner /> : list.error || !list.data ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : list.data.items.length === 0 ? <Empty>No events.</Empty> : (
        <>
          <Table head={['#', 'Time', 'Event', 'Actor', 'Result', 'Resource']}>
            {list.data.items.map((e) => <tr key={e.seq} className="cursor-pointer" onClick={() => setSel(e.seq)}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td><button type="button" className="underline" onClick={() => setSel(e.seq)}>{e.event_type}</button></td><td className="text-xs">{e.actor}</td><td><St v={e.result} /></td><td className="font-mono text-xs">{e.resource_kind} {short(e.resource_id, 8)}</td></tr>)}
          </Table>
          <Pager total={list.data.total} limit={list.data.limit} offset={list.data.offset} onChange={setOffset} />
        </>
      )}
      {ev && <div className="mt-3 rounded border border-veil/15 p-3"><p className="text-xs">entry <span className="font-mono">{short(ev.entry_hash, 16)}</span> · correlation {short(ev.correlation_id, 10)}</p><Json v={ev.payload} /></div>}
    </Panel>
  );
}
