'use client';

/** Operator observations, finding links and point-in-time snapshots of one campaign. The server decides who may record and when. */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CAMPAIGN_PERMISSIONS as P, Campaign, campaignsApi, saveBlob } from '@/lib/api/campaigns';
import { intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Empty, ErrorBox, KV, usePermissions } from '@/components/features/platform-audit/shared';
import { Panel } from '@/components/console';
import { ChainBadge, Json, Need, STATUS_TONE, Short, btn, errMsg, fmt, inputCls, toUnix } from './common';
import { OBSERVATION_TYPE, parsePayload } from './observation';

export function CampaignRecords({ ws, c }: { ws: string; c: Campaign }) {
  return <><LinkedFindings ws={ws} c={c} /><RecordObservation ws={ws} c={c} /></>;
}

function useWrite(ws: string, c: Campaign) {
  const perm = usePermissions();
  const allowed = perm.has(P.manage);
  const active = c.status === 'active';
  return { allowed, active, can: allowed && active };
}

function LinkedFindings({ ws, c }: { ws: string; c: Campaign }) {
  const id = c.campaign_id; const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const w = useWrite(ws, c);
  const [q, setQ] = useState(''); const [pick, setPick] = useState('');
  // linked findings come from the recorded event log
  const state = useQuery({ queryKey: ['cg', ws, 'replay', id, undefined], queryFn: () => campaignsApi.replay(ws, id) });
  const findings = useQuery({ queryKey: ['cg', ws, 'finding-picker', q], queryFn: () => intelligenceApi.findings(ws, { q: q || undefined, limit: 100 }), retry: false });
  const link = useMutation({
    mutationFn: (findingId: string) => campaignsApi.linkFinding(ws, id, findingId) as Promise<unknown>,
    onSuccess: (r) => { toast((r as { already_linked?: boolean }).already_linked ? 'Finding was already linked' : 'Finding linked', 'success'); setPick(''); qc.invalidateQueries({ queryKey: ['cg', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const linked: string[] = state.data?.state?.findings ?? [];
  const items = findings.data?.items ?? [];
  const title = (fid: string) => items.find((f) => f.finding_id === fid)?.title;
  return (
    <Panel title="Linked findings" subtitle="A link records that a finding belongs to this campaign. It cannot be removed, and it does not validate the finding.">
      {state.isLoading ? <LoadingSpinner /> : state.error ? <ErrorBox error={state.error} onRetry={() => state.refetch()} /> : !linked.length ? <Empty>No finding is linked.</Empty> : (
        <ul className="text-sm">{linked.map((fid) => <li key={fid}>{title(fid) ? `${title(fid)} · ` : ''}<span className="break-all font-mono text-xs">{fid}</span></li>)}</ul>
      )}
      {!w.allowed && <Need perm={P.manage} />}
      {!w.active && <p className="mt-1 text-xs text-text-secondary">Findings can be linked only while the campaign is active.</p>}
      <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
        <input aria-label="Search findings" placeholder="Search findings" value={q} onChange={(e) => setQ(e.target.value)} className={`${inputCls} w-52`} />
        <select aria-label="Finding to link" value={pick} onChange={(e) => setPick(e.target.value)} className={`${inputCls} max-w-md`}><option value="">Select a finding</option>{items.filter((f) => !linked.includes(f.finding_id)).map((f) => <option key={f.finding_id} value={f.finding_id}>{f.severity}: {f.title}</option>)}</select>
        <button type="button" className={btn} disabled={!w.can || !pick || link.isPending} onClick={() => { if (window.confirm('Link this finding to the campaign? The link is permanent.')) link.mutate(pick); }}>Link finding</button>
      </div>
      {findings.error ? <p role="alert" className="mt-1 text-xs text-red-300">Findings unavailable: {errMsg(findings.error)}</p> : null}
    </Panel>
  );
}

function RecordObservation({ ws, c }: { ws: string; c: Campaign }) {
  const id = c.campaign_id; const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const w = useWrite(ws, c);
  const [type, setType] = useState('op.observation'); const [payload, setPayload] = useState('{\n  "note": ""\n}');
  const parsed = parsePayload(payload);
  const rec = useMutation({
    mutationFn: () => campaignsApi.recordEvent(ws, id, type.trim(), parsed.value!) as Promise<unknown>,
    onSuccess: () => { toast('Observation recorded', 'success'); qc.invalidateQueries({ queryKey: ['cg', ws] }); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const ok = OBSERVATION_TYPE.test(type.trim());
  const result = rec.data as { seq: number; entry_hash: string } | undefined;
  return (
    <Panel title="Record an observation" subtitle="Appends an operator event to the hash-chained timeline. It cannot be edited or deleted, and governance event types cannot be written this way. Do not include secrets.">
      {!w.allowed && <Need perm={P.manage} />}
      {!w.active && <p className="mb-1 text-xs text-text-secondary">Observations can be recorded only while the campaign is active.</p>}
      <div className="space-y-2 text-sm">
        <input aria-label="Event type" value={type} maxLength={64} onChange={(e) => setType(e.target.value)} className={`${inputCls} w-64`} />
        {!ok && <p className="text-xs text-red-300">The type must look like op.name (lower case letters, digits, dot, underscore).</p>}
        <textarea aria-label="Event payload JSON" rows={4} value={payload} onChange={(e) => setPayload(e.target.value)} className={`${inputCls} w-full font-mono text-xs`} />
        {parsed.error && <p className="text-xs text-red-300">{parsed.error}</p>}
        <button type="button" className={btn} disabled={!w.can || !ok || !!parsed.error || rec.isPending} onClick={() => rec.mutate()}>Record observation</button>
        {result && <p role="status" className="text-xs">Recorded as event #{result.seq}, hash <Short v={result.entry_hash} n={16} /></p>}
      </div>
    </Panel>
  );
}

export function SnapshotPanel({ ws, c }: { ws: string; c: Campaign }) {
  const id = c.campaign_id;
  const [mode, setMode] = useState<'at' | 'seq'>('at'); const [value, setValue] = useState('');
  const snap = useMutation({ mutationFn: () => campaignsApi.snapshot(ws, id, mode === 'seq' ? { seq: Number(value) } : { at: toUnix(value)! }) });
  const r = snap.data;
  const valid = mode === 'seq' ? /^\d+$/.test(value) : !!value && !!toUnix(value);
  return (
    <Panel title="Point-in-time snapshot" subtitle="The campaign state as recorded at a moment or at an event number.">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <select aria-label="Snapshot by" value={mode} onChange={(e) => { setMode(e.target.value as 'at' | 'seq'); setValue(''); snap.reset(); }} className={inputCls}><option value="at">At date and time</option><option value="seq">At event number</option></select>
        <input aria-label={mode === 'at' ? 'Snapshot time' : 'Snapshot event number'} type={mode === 'at' ? 'datetime-local' : 'number'} min={0} value={value} onChange={(e) => { setValue(e.target.value); snap.reset(); }} className={inputCls} />
        <button type="button" className={btn} disabled={!valid || snap.isPending} onClick={() => snap.mutate()}>Take snapshot</button>
        {r && <button type="button" className={btn} onClick={() => saveBlob(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }), `campaign-snapshot-${id.slice(0, 8)}-${r.as_of_seq}.json`)}>Download JSON</button>}
      </div>
      {snap.error ? <p role="alert" className="mt-2 text-sm text-red-300">{errMsg(snap.error)}</p> : null}
      {r && (
        <div className="mt-2 space-y-1 text-sm">
          <div className="flex flex-wrap items-center gap-2"><ChainBadge check={r.integrity} label="Event chain" />{r.state.status ? <Badge tone={STATUS_TONE[r.state.status]}>{r.state.status}</Badge> : null}<span className="text-xs text-text-secondary">state digest <Short v={r.state_digest} /></span></div>
          <KV label="Events">{r.events_replayed} of {r.events_total} replayed, up to #{r.as_of_seq}{mode === 'at' && value ? ` (${fmt(toUnix(value))})` : ''}</KV>
          {r.events_replayed === 0 ? <Empty>The campaign had no recorded event at that point.</Empty> : <Json value={r.state} />}
        </div>
      )}
    </Panel>
  );
}
