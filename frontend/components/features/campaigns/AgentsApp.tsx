'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CAMPAIGN_PERMISSIONS as P, campaignsApi } from '@/lib/api/campaigns';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Drawer, Empty, ErrorBox, KV, usePermissions } from '@/components/features/platform-audit/shared';
import { Radio } from 'lucide-react';
import { ConsoleHeader, Panel, Pill, StatTile, TabRail } from '@/components/console';
import { Need, STATUS_TONE, Section, Short, WorkspaceSelect, btn, btnDanger, errMsg, fmt, inputCls, useWorkspace } from './common';

export function AgentsApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const [open, setOpen] = useState<string | null>(null);
  const [tab, setTab] = useState<'inventory' | 'revocations'>('inventory');
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Agents', tab === 'inventory' ? 'Inventory' : 'Revocation list']}
        title="Authorized Agent Administration"
        icon={Radio}
        subtitle="Administration only: explicit enrollment with a one-time token and a client certificate, inventory, health, sessions, certificate renewal and revocation. There is deliberately no way to send an agent work from this platform: no tasking, no command channel, no scheduling of actions."
        pills={<Pill tone="warn" dot>No tasking</Pill>}
        actions={<WorkspaceSelect ws={ws} setWs={(w) => { setWs(w); setOpen(null); }} list={list} />}
      />
      <TabRail ariaLabel="Agent sections" active={tab} onChange={(id) => setTab(id as 'inventory' | 'revocations')} tabs={[{ id: 'inventory', label: 'Inventory' }, { id: 'revocations', label: 'Revocation list' }]} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available.</Empty></GlassCard> : (
        <main>{tab === 'inventory' ? <Inventory ws={ws} onOpen={setOpen} /> : <Revocations ws={ws} />}{open && <AgentDrawer ws={ws} id={open} onClose={() => setOpen(null)} />}</main>
      )}
    </div>
  );
}

function Inventory({ ws, onOpen }: { ws: string; onOpen: (id: string) => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions();
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'agents'], queryFn: () => campaignsApi.agents(ws), enabled: perm.has(P.agentsRead), refetchInterval: 20000 });
  const [name, setName] = useState(''); const [ttl, setTtl] = useState('3600');
  const [issued, setIssued] = useState<{ name: string; token: string; expires: number } | null>(null);
  const create = useMutation({ mutationFn: () => campaignsApi.createAgent(ws, name, Number(ttl)), onSuccess: (r) => { setIssued({ name: r.name, token: r.enrollment_token, expires: r.token_expires_at }); setName(''); qc.invalidateQueries({ queryKey: ['cg', ws, 'agents'] }); }, onError: (e) => toast(errMsg(e), 'error') });
  const items = data?.items ?? [];
  const count = (s: string) => items.filter((a) => a.health.state === s).length;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-4"><StatTile label="Registered" value={items.length} /><StatTile label="Online" value={count('online')} /><StatTile label="Stale / offline" value={count('stale') + count('offline')} /><StatTile label="Revoked" value={count('revoked')} /></div>
      <Panel title="Enroll an agent" subtitle="Step 1: register the agent here and copy the one-time token (shown once; only its hash is stored). Step 2: the agent presents the token with a certificate signing request to the enrollment endpoint and receives a client certificate.">
        {!perm.has(P.agentsAdmin) && <Need perm={P.agentsAdmin} />}
        <div className="flex flex-wrap items-center gap-2 text-sm"><input aria-label="Agent name" placeholder="agent name" value={name} onChange={(e) => setName(e.target.value)} className={`${inputCls} w-64`} />
          <label className="text-xs text-text-secondary">Token valid for<select aria-label="Token lifetime" value={ttl} onChange={(e) => setTtl(e.target.value)} className={`${inputCls} ml-2`}><option value="900">15 min</option><option value="3600">1 hour</option><option value="86400">24 hours</option></select></label>
          <button type="button" className={btn} disabled={!perm.has(P.agentsAdmin) || !name.trim() || create.isPending} onClick={() => create.mutate()}>Register agent</button></div>
        {issued && <div role="status" className="mt-3 rounded border border-amber-400/40 p-3 text-sm"><b>Enrollment token for {issued.name}</b> (expires {fmt(issued.expires)}). Copy it now; it cannot be shown again.
          <div className="mt-1 flex items-center gap-2"><code className="break-all rounded bg-black/30 px-2 py-1 text-xs">{issued.token}</code><button type="button" className={btn} onClick={() => navigator.clipboard?.writeText(issued.token)}>Copy</button><button type="button" className="underline" onClick={() => setIssued(null)}>Dismiss</button></div></div>}
      </Panel>
      <Panel title="Agent inventory">
        {!perm.has(P.agentsRead) ? <Need perm={P.agentsRead} /> : isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !items.length ? <Empty>No agents registered.</Empty> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Name</th><th>Health</th><th>Host</th><th>Version</th><th>Last seen</th><th>Certificate</th><th /></tr></thead>
            <tbody>{items.map((a) => <tr key={a.agent_id}><td>{a.name}</td><td><Badge tone={STATUS_TONE[a.health.state]}>{a.health.state.replace('_', ' ')}</Badge></td><td>{a.hostname ?? '-'}<div className="text-xs text-text-secondary">{a.platform ?? ''}</div></td><td>{a.version ?? '-'}</td><td className="text-xs">{fmt(a.health.last_seen)}</td>
              <td className="text-xs">{a.certificate ? <>#{a.certificate.serial.slice(0, 8)} · {a.health.cert_days_left}d left {a.health.cert_expiring && <Badge tone={STATUS_TONE.stale}>expiring</Badge>}</> : '-'}</td><td><button type="button" className="text-accent underline" onClick={() => onOpen(a.agent_id)}>Open</button></td></tr>)}</tbody></table>
        )}
      </Panel>
    </>
  );
}

function AgentDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const qc = useQueryClient(); const toast = useUIStore((s) => s.addToast); const perm = usePermissions();
  const { data: a, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'agent', id], queryFn: () => campaignsApi.agent(ws, id) });
  const [reason, setReason] = useState(''); const [token, setToken] = useState<string | null>(null);
  const inv = () => qc.invalidateQueries({ queryKey: ['cg', ws] });
  const bad = (e: unknown) => toast(errMsg(e), 'error');
  const revoke = useMutation({ mutationFn: () => campaignsApi.revokeAgent(ws, id, reason), onSuccess: () => { toast('Agent and all its certificates revoked', 'success'); inv(); }, onError: bad });
  const renew = useMutation({ mutationFn: () => campaignsApi.renewalToken(ws, id), onSuccess: (r) => { setToken(r.enrollment_token); inv(); }, onError: bad });
  const revCert = useMutation({ mutationFn: (s: string) => campaignsApi.revokeCert(ws, s, reason), onSuccess: () => { toast('Certificate revoked', 'success'); inv(); }, onError: bad });
  const admin = perm.has(P.agentsAdmin);
  return (
    <Drawer title={a?.name ?? 'Agent'} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !a ? <ErrorBox error={error} onRetry={() => refetch()} /> : (
        <div className="space-y-2 text-sm">
          <KV label="Agent ID"><span className="font-mono text-xs">{a.agent_id}</span></KV><KV label="Health"><Badge tone={STATUS_TONE[a.health.state]}>{a.health.state.replace('_', ' ')}</Badge></KV>
          <KV label="Host">{a.hostname ?? '-'} · {a.platform ?? '-'} · v{a.version ?? '-'}</KV><KV label="Enrolled">{fmt(a.enrolled_at)}</KV><KV label="Last seen">{fmt(a.health.last_seen)}</KV>
          {a.revoked_at && <div role="alert" className="rounded border border-red-400/40 p-2 text-xs text-red-200">Revoked {fmt(a.revoked_at)}: {a.revoke_reason}</div>}
          {a.last_report && <><Section>Last health report (as sent by the agent)</Section><pre className="max-h-40 overflow-auto rounded bg-black/20 p-2 text-xs">{JSON.stringify(a.last_report, null, 2)}</pre></>}
          <Section>Certificates</Section>
          <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Serial</th><th>Fingerprint</th><th>Valid until</th><th>Status</th><th /></tr></thead>
            <tbody>{a.certificates.map((c) => <tr key={c.serial}><td className="font-mono">{c.serial.slice(0, 10)}…</td><td><Short v={c.fingerprint} /></td><td>{fmt(c.not_after)}</td><td><Badge tone={STATUS_TONE[c.status === 'active' ? 'online' : 'revoked']}>{c.status}</Badge></td>
              <td>{c.status === 'active' && <button type="button" className="text-red-300 underline disabled:opacity-40" disabled={!admin || !reason.trim()} onClick={() => revCert.mutate(c.serial)}>Revoke</button>}</td></tr>)}</tbody></table>
          <Section>Sessions</Section>
          {!a.sessions.length ? <Empty>No sessions yet.</Empty> : <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Started</th><th>Last seen</th><th>From</th><th>Ended</th></tr></thead><tbody>{a.sessions.map((s) => <tr key={s.session_id}><td>{fmt(s.started_at)}</td><td>{fmt(s.last_seen)}</td><td>{s.remote_addr ?? '-'}</td><td>{s.ended_at ? `${fmt(s.ended_at)} (${s.end_reason})` : 'open'}</td></tr>)}</tbody></table>}
          <Section>Audit events</Section>
          <div className="max-h-48 overflow-auto"><table className="w-full text-xs"><tbody>{a.events.map((e) => <tr key={e.event_id}><td className="whitespace-nowrap">{fmt(e.occurred_at)}</td><td>{e.action}</td><td>{e.actor}</td></tr>)}</tbody></table></div>
          <Section>Administration</Section>
          {!admin ? <Need perm={P.agentsAdmin} /> : a.status !== 'revoked' && (
            <>
              <input aria-label="Reason" placeholder="Reason (required to revoke)" value={reason} onChange={(e) => setReason(e.target.value)} className={`${inputCls} w-full`} />
              <div className="flex flex-wrap gap-2"><button type="button" className={btn} disabled={renew.isPending} onClick={() => renew.mutate()}>Issue certificate-renewal token</button><button type="button" className={btnDanger} disabled={!reason.trim() || revoke.isPending} onClick={() => revoke.mutate()}>Revoke agent</button></div>
              {token && <div role="status" className="rounded border border-amber-400/40 p-2 text-xs">Renewal token (shown once): <code className="break-all">{token}</code></div>}
            </>
          )}
        </div>
      )}
    </Drawer>
  );
}

function Revocations({ ws }: { ws: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['cg', ws, 'revocations'], queryFn: () => campaignsApi.revocationList(ws) });
  const { data: ca } = useQuery({ queryKey: ['cg', 'agent-ca'], queryFn: () => campaignsApi.agentCa(), retry: false });
  return (
    <>
      <Panel title="Revoked certificates">
        {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !data?.items.length ? <Empty>No certificates have been revoked.</Empty> : (
          <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Serial</th><th>Agent</th><th>Fingerprint</th><th>When</th><th>Reason</th></tr></thead>
            <tbody>{data.items.map((r) => <tr key={r.serial}><td className="font-mono text-xs">{r.serial}</td><td><Short v={r.agent_id} n={8} /></td><td><Short v={r.fingerprint} /></td><td className="text-xs">{fmt(r.revoked_at)}</td><td>{r.revoke_reason}</td></tr>)}</tbody></table>
        )}
      </Panel>
      {ca && <Panel title="Agent CA certificate" subtitle="Trust anchor agents receive at enrollment."><pre className="max-h-40 overflow-auto rounded bg-black/20 p-2 text-xs">{ca.ca_pem}</pre></Panel>}
    </>
  );
}
