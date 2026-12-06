'use client';

import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { campaignsApi } from '@/lib/api/campaigns';
import { EVIDENCE_PERMISSIONS as P, Replay, evidenceApi as api } from '@/lib/api/evidence-intel';
import { Drawer, Field, Json, Pager, St, Table, btn, errMsg, inputCls, short } from './ui';

type Perm = { has: (p: string) => boolean; loading: boolean };
const SOURCES = ['campaign', 'validation', 'operations'];

/** Replay Studio. Every control moves a cursor over RECORDED events and re-derives state from them. Nothing here can trigger a validation, an agent, a scan or any network call. */
export function ReplayTab({ ws, perm }: { ws: string; perm: Perm }) {
  const qc = useQueryClient();
  const camps = useQuery({ queryKey: ['ei', ws, 'campaigns'], queryFn: () => campaignsApi.list(ws) });
  const [cid, setCid] = useState(''); const [replay, setReplay] = useState<Replay | null>(null); const [msg, setMsg] = useState<string | null>(null);
  const [filters, setFilters] = useState<Record<string, string>>({}); const [playing, setPlaying] = useState(false); const [offset, setOffset] = useState(0);
  const [sel, setSel] = useState<number | null>(null); const [ts, setTs] = useState(''); const [cmpA, setCmpA] = useState(''); const [cmpB, setCmpB] = useState('');
  const rid = replay?.replay_id;
  const start = useMutation({ mutationFn: () => api.startReplay(ws, cid, filters), onSuccess: (r) => { setReplay(r); setMsg(null); setPlaying(false); setOffset(0); }, onError: (e) => setMsg(errMsg(e)) });
  const pos = replay?.position ?? 0; const total = replay?.total_events ?? 0;
  const state = useQuery({ queryKey: ['ei', ws, 'rstate', rid, pos], queryFn: () => api.replayState(ws, rid!), enabled: !!rid });
  const timeline = useQuery({ queryKey: ['ei', ws, 'rtimeline', rid, JSON.stringify(filters), offset], queryFn: () => api.timeline(ws, rid!, { ...filters, limit: 100, offset }), enabled: !!rid });
  const snaps = useQuery({ queryKey: ['ei', ws, 'snaps', cid], queryFn: () => api.snapshots(ws, cid), enabled: !!cid });
  const cons = useMutation({ mutationFn: () => api.consistency(ws, cid) });
  const makeSnap = useMutation({ mutationFn: () => api.createSnapshot(ws, cid, pos), onSuccess: () => qc.invalidateQueries({ queryKey: ['ei', ws, 'snaps'] }), onError: (e) => setMsg(errMsg(e)) });
  const cmp = useMutation({ mutationFn: () => api.compare(ws, rid!, Number(cmpA), Number(cmpB)), onError: (e) => setMsg(errMsg(e)) });
  const move = async (body: Parameters<typeof api.move>[2]) => { try { setReplay(await api.move(ws, rid!, body)); setMsg(null); } catch (e) { setMsg(errMsg(e)); setPlaying(false); } };
  const posRef = useRef(pos); posRef.current = pos;
  useEffect(() => {
    if (!playing || !rid) return;
    const t = setInterval(() => { if (posRef.current >= total) { setPlaying(false); return; } move({ step: 1 }); }, 900);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, rid, total]);
  const ev = timeline.data?.items.find((e) => e.position === sel);
  const st = state.data;
  return (
    <>
      <Panel title="Campaign replay studio" subtitle="Reconstructs what was RECORDED: campaign governance, validation and operations events in one verified timeline. Replay never re-runs a module or touches a target.">
        <div className="flex flex-wrap items-end gap-3">
          <Field label="Campaign"><select aria-label="Replay campaign" value={cid} onChange={(e) => { setCid(e.target.value); setReplay(null); }} className={`${inputCls} w-72`}><option value="">Select a campaign</option>{(camps.data?.items ?? []).map((c) => <option key={c.campaign_id} value={c.campaign_id}>{c.name} ({c.status})</option>)}</select></Field>
          <button type="button" className={btn} disabled={!cid || start.isPending} onClick={() => start.mutate()}>Start replay session</button>
          {cid && perm.has(P.read) && <button type="button" className={btn} disabled={cons.isPending} onClick={() => cons.mutate()}>Check journal consistency</button>}
        </div>
        {cons.data && <p role="status" className="mt-2 text-sm">Journal <St v={cons.data.ok ? 'ok' : 'failed'} /> · {cons.data.events} events {cons.data.problems.length ? `· ${cons.data.problems.join('; ')}` : ''}</p>}
        {msg && <p role="alert" className="mt-2 text-sm text-red-700 dark:text-red-300">{msg}</p>}
        {!replay && <div className="mt-3"><Empty>Pick a campaign and start a session. Sessions are private to you and auditors.</Empty></div>}
      </Panel>
      {replay && (
        <>
          <Panel title="Controls" subtitle={`Position ${pos} of ${total} recorded events`}>
            <div className="mb-2 flex flex-wrap gap-2 text-xs">{Object.entries(replay.integrity).map(([k, v]) => <span key={k}>{k} chain <St v={v.present === false ? 'none' : v.ok ? 'ok' : 'failed'} />{!v.ok && v.reason ? ` ${v.reason}` : ''}</span>)}</div>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" className={btn} onClick={() => move({ position: 0 })} disabled={pos === 0}>⏮ Start</button>
              <button type="button" className={btn} onClick={() => move({ step: -1 })} disabled={pos === 0}>◀ Step back</button>
              <button type="button" className={btn} onClick={() => setPlaying((p) => !p)} disabled={pos >= total && !playing}>{playing ? '⏸ Pause' : '▶ Play'}</button>
              <button type="button" className={btn} onClick={() => move({ step: 1 })} disabled={pos >= total}>Step forward ▶</button>
              <button type="button" className={btn} onClick={() => move({ position: total })} disabled={pos >= total}>End ⏭</button>
              <input type="range" aria-label="Replay position" min={0} max={total} value={pos} onChange={(e) => move({ position: Number(e.target.value) })} className="w-64" />
            </div>
            <div className="mt-3 flex flex-wrap items-end gap-3">
              <Field label="Jump to time"><input type="datetime-local" aria-label="Jump to time" value={ts} onChange={(e) => setTs(e.target.value)} className={inputCls} /></Field>
              <button type="button" className={btn} disabled={!ts} onClick={() => move({ timestamp: new Date(ts).getTime() / 1000 })}>Go</button>
              <Field label="Checkpoint (verified snapshot)"><select aria-label="Checkpoint" value="" onChange={(e) => e.target.value && move({ checkpoint: e.target.value })} className={inputCls}><option value="">Jump to…</option>{(snaps.data?.items ?? []).map((s) => <option key={s.snapshot_id} value={s.snapshot_id}>position {s.position} ({short(s.digest, 8)})</option>)}</select></Field>
              {perm.has(P.admin) && <button type="button" className={btn} disabled={makeSnap.isPending} onClick={() => makeSnap.mutate()}>Save checkpoint at this position</button>}
            </div>
            {replay.current_event && <p className="mt-2 text-xs">Current event: {replay.current_event.type} ({replay.current_event.source}) at {fmt(replay.current_event.at)}</p>}
          </Panel>
          <Panel title="Reconstructed state" subtitle={st ? `as of ${fmt(st.as_of)} · digest ${short(st.state_digest, 16)}` : undefined}>
            {state.isLoading ? <LoadingSpinner /> : state.error || !st ? <ErrorBox error={state.error} onRetry={() => state.refetch()} /> : (
              <div className="space-y-3 text-sm">
                <p>Deterministic <St v={st.deterministic ? 'ok' : 'failed'} /> · journal <St v={st.trusted ? 'ok' : 'failed'} />{!st.trusted && <span className="text-xs text-red-700 dark:text-red-300"> an event chain failed verification: only the trusted prefix was replayed</span>}
                  {st.snapshot_used ? <span className="text-xs"> · started from verified checkpoint {short(st.snapshot_used, 8)}</span> : null}{st.snapshot_problem ? <span className="text-xs text-amber-700 dark:text-amber-300"> · {st.snapshot_problem}; rebuilt from events</span> : null}</p>
                <div className="grid gap-3 md:grid-cols-3">
                  <StateBox title="Campaign" rows={{ status: st.state.campaign?.status ?? '-', scope_items: Object.keys(st.state.campaign?.scope ?? {}).length, members: Object.keys(st.state.campaign?.members ?? {}).length, approvals: Object.keys(st.state.campaign?.approvals ?? {}).length, evidence_attached: (st.state.campaign?.evidence ?? []).length, findings: (st.state.campaign?.findings ?? []).length }} />
                  <StateBox title="Validation" rows={{ plans: Object.keys(st.state.validation?.plans ?? {}).length, results: Object.keys(st.state.validation?.results ?? {}).length, ...Object.fromEntries(Object.entries(Object.values(st.state.validation?.plans ?? {}).reduce((a: Record<string, number>, p: any) => ({ ...a, [`plans_${p.status}`]: (a[`plans_${p.status}`] ?? 0) + 1 }), {}))) }} />
                  <StateBox title="Operations and graph" rows={{ controllers: Object.keys(st.state.operations?.controllers ?? {}).length, sessions: Object.keys(st.state.operations?.sessions ?? {}).length, agents: Object.keys(st.state.operations?.agents ?? {}).length, graph_links: st.state.graph?.links ?? 0 }} />
                </div>
                <details><summary className="cursor-pointer text-xs">Full state JSON</summary><Json v={st.state} /></details>
              </div>
            )}
          </Panel>
          <Panel title="Timeline" subtitle="Filters narrow this list only; the state above always uses every event up to the position.">
            <div className="mb-3 flex flex-wrap gap-2">
              <input aria-label="Filter actor" placeholder="actor" value={filters.actor ?? ''} onChange={(e) => { setFilters({ ...filters, actor: e.target.value }); setOffset(0); }} className={`${inputCls} w-32`} />
              <select aria-label="Filter source" value={filters.source ?? ''} onChange={(e) => { setFilters({ ...filters, source: e.target.value }); setOffset(0); }} className={inputCls}><option value="">All sources</option>{SOURCES.map((s) => <option key={s}>{s}</option>)}</select>
              <input aria-label="Filter event type" placeholder="event type prefix" value={filters.event_type ?? ''} onChange={(e) => { setFilters({ ...filters, event_type: e.target.value }); setOffset(0); }} className={`${inputCls} w-40`} />
              <input aria-label="Filter asset" placeholder="asset id" value={filters.asset_id ?? ''} onChange={(e) => { setFilters({ ...filters, asset_id: e.target.value }); setOffset(0); }} className={`${inputCls} w-32`} />
              <input aria-label="Filter finding" placeholder="finding id" value={filters.finding_id ?? ''} onChange={(e) => { setFilters({ ...filters, finding_id: e.target.value }); setOffset(0); }} className={`${inputCls} w-32`} />
              <input aria-label="Filter plan or task" placeholder="plan / task id" value={filters.plan_id ?? ''} onChange={(e) => { setFilters({ ...filters, plan_id: e.target.value }); setOffset(0); }} className={`${inputCls} w-36`} />
            </div>
            {timeline.isLoading ? <LoadingSpinner /> : timeline.error || !timeline.data ? <ErrorBox error={timeline.error} onRetry={() => timeline.refetch()} /> : timeline.data.items.length === 0 ? <Empty>No recorded event matches.</Empty> : (
              <>
                <Table head={['#', 'Time', 'Source', 'Event', 'Actor', 'Result']}>
                  {timeline.data.items.map((e) => (
                    <tr key={e.position} className={`cursor-pointer ${e.position === pos ? 'font-semibold' : ''}`} onClick={() => setSel(e.position)}>
                      <td>{e.position}</td><td className="text-xs">{fmt(e.at)}</td><td className="text-xs">{e.source}</td><td><button type="button" className="underline" onClick={() => setSel(e.position)}>{e.type}</button></td><td className="text-xs">{e.actor}</td><td><St v={e.result} /></td>
                    </tr>
                  ))}
                </Table>
                <Pager total={timeline.data.total} limit={timeline.data.limit} offset={timeline.data.offset} onChange={setOffset} />
              </>
            )}
          </Panel>
          <Panel title="Compare two positions">
            <div className="flex flex-wrap items-end gap-3">
              <Field label="Position A"><input aria-label="Position A" value={cmpA} onChange={(e) => setCmpA(e.target.value)} className={`${inputCls} w-28`} inputMode="numeric" /></Field>
              <Field label="Position B"><input aria-label="Position B" value={cmpB} onChange={(e) => setCmpB(e.target.value)} className={`${inputCls} w-28`} inputMode="numeric" /></Field>
              <button type="button" className={btn} disabled={cmpA === '' || cmpB === '' || cmp.isPending} onClick={() => cmp.mutate()}>Compare</button>
            </div>
            {cmp.data && (
              <div className="mt-3 space-y-2 text-sm">
                <p>{cmp.data.identical ? 'The two states are identical.' : `${cmp.data.differences.length} difference(s) across ${cmp.data.events_between.length} event(s).`}</p>
                {cmp.data.differences.length > 0 && <Table head={['Path', 'Change', 'From', 'To']}>{cmp.data.differences.slice(0, 100).map((d, i) => <tr key={i}><td className="font-mono text-xs">{d.path}</td><td>{d.change}</td><td className="text-xs">{d.from === undefined ? '-' : JSON.stringify(d.from).slice(0, 60)}</td><td className="text-xs">{d.to === undefined ? '-' : JSON.stringify(d.to).slice(0, 60)}</td></tr>)}</Table>}
              </div>
            )}
          </Panel>
          {ev && <Drawer title={`Event ${ev.position}: ${ev.type}`} onClose={() => setSel(null)}>
            <div className="space-y-2 text-sm"><p className="text-xs">{ev.source} #{ev.seq} · {fmt(ev.at)} · {ev.actor} · correlation {short(ev.correlation_id, 10)}</p><p className="break-all font-mono text-xs">entry hash {ev.entry_hash}</p><Json v={ev.payload} />
              <button type="button" className={btn} onClick={() => move({ position: ev.position })}>Move cursor here</button></div></Drawer>}
        </>
      )}
    </>
  );
}

function StateBox({ title, rows }: { title: string; rows: Record<string, unknown> }) {
  return (
    <div className="rounded border border-veil/15 p-2"><h4 className="mb-1 text-xs font-medium">{title}</h4><dl className="grid grid-cols-[1fr_auto] gap-x-3 text-xs">{Object.entries(rows).map(([k, v]) => <div key={k} className="contents"><dt className="text-text-secondary">{k.replace(/_/g, ' ')}</dt><dd>{String(v)}</dd></div>)}</dl></div>
  );
}
