'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { AdvisoryLookup } from '@/components/features/AdvisoryLookup';
import { useQuery } from '@tanstack/react-query';
import { Cable } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { ConsoleHeader, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { OPS_PERMISSIONS as P, opsApi } from '@/lib/api/redteam-ops';
import { WorkspaceSelect, fmt, useWorkspace } from '@/components/features/campaigns/common';
import { AgentsTab, EnrollmentTab, SessionsTab } from './AgentsTab';
import { CertificatesTab, AuditTab } from './CertsAuditTab';
import { ControllersTab, EndpointsTab } from './ControllersTab';
import { TasksTab } from './TasksTab';
import { St, Table } from './ui';

const TABS = [['overview', 'Overview'], ['controllers', 'Controllers'], ['endpoints', 'Endpoints'], ['agents', 'Agents'], ['tasks', 'Tasks'], ['sessions', 'Sessions'], ['enrollment', 'Enrollment'], ['certificates', 'Certificates'], ['health', 'Health'], ['audit', 'Audit']] as const;
type Tab = (typeof TABS)[number][0];

export function OpsApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const perm = usePermissions();
  const [tab, setTab] = useState<Tab>('overview');
  useEffect(() => { const h = window.location.hash.replace('#', ''); if (TABS.some(([id]) => id === h)) setTab(h as Tab); }, []);
  const go = (t: string) => { setTab(t as Tab); try { window.history.replaceState(null, '', `#${t}`); } catch { /* ignore */ } };
  return (
    <div className="console-stack">
      <AdvisoryLookup workspace={ws} />
      <ConsoleHeader
        crumbs={['Operations', TABS.find(([id]) => id === tab)?.[1] ?? '']}
        title="C2 Operations Control Plane"
        icon={Cable}
        subtitle="Authorized controller administration: controller registry, communication endpoints, agent enrollment and identity, certificate-bound sessions, health and revocation, all governed by campaigns. Tasks are queued by an operator, delivered only through the agent's own signed heartbeat, and never pushed directly."
        pills={<><Pill tone="warn" dot>Governed tasking</Pill><Pill dot>Campaign-governed</Pill></>}
        actions={<WorkspaceSelect ws={ws} setWs={setWs} list={list} />}
      />
      <TabRail ariaLabel="Operations sections" active={tab} onChange={go} tabs={TABS.map(([id, label]) => ({ id, label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. <Link href="/workspaces" className="text-accent underline">Create one under Workspaces first.</Link></Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} go={go} />}
          {tab === 'controllers' && <ControllersTab ws={ws} perm={perm} />}
          {tab === 'endpoints' && <EndpointsTab ws={ws} perm={perm} />}
          {tab === 'agents' && <AgentsTab ws={ws} perm={perm} />}
          {tab === 'tasks' && <TasksTab ws={ws} perm={perm} />}
          {tab === 'sessions' && <SessionsTab ws={ws} perm={perm} />}
          {tab === 'enrollment' && <EnrollmentTab ws={ws} perm={perm} />}
          {tab === 'certificates' && <CertificatesTab ws={ws} perm={perm} />}
          {tab === 'health' && <HealthTab ws={ws} />}
          {tab === 'audit' && <AuditTab ws={ws} perm={perm} />}
          {!perm.loading && !perm.has(P.read) && <p className="mt-3 text-xs text-text-secondary">Your role lacks {P.read}; data requests will be refused by the API.</p>}
        </main>
      )}
    </div>
  );
}

function Overview({ ws, go }: { ws: string; go: (t: string) => void }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ro', ws, 'overview'], queryFn: () => opsApi.overview(ws), refetchInterval: 15000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const sessions = Object.entries(data.sessions.by_state).map(([id, value]) => ({ id, label: id.toLowerCase(), value, color: id === 'CONNECTED' ? 'var(--green)' : id === 'IDLE' ? 'var(--amber)' : id === 'REVOKED' || id === 'FAILED' ? 'var(--red)' : 'var(--muted)' }));
  const certWarn = (data.certificates.summary.expiring ?? 0) + (data.certificates.summary.expired ?? 0);
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Controllers registered" value={data.controllers.registered} hint={`${data.controllers.healthy} healthy · ${data.controllers.degraded} degraded · ${data.controllers.unhealthy} unhealthy`} />
        <StatTile label="Agents registered" value={data.agents.registered} tone="blue" hint={`${data.agents.enrolled} enrolled · ${data.agents.pending} pending · ${data.agents.revoked} revoked`} />
        <StatTile label="Connected sessions" value={data.sessions.connected} tone="green" hint={`${data.sessions.expired} expired · ${data.sessions.revoked} revoked`} />
        <StatTile label="Pending enrollments" value={data.enrollments.pending} tone="amber" hint={`${data.endpoints.active}/${data.endpoints.total} endpoints active`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Sessions by state" subtitle={data.scope}>
          {sessions.length ? <RadialWheel segments={sessions} centerValue={sessions.reduce((a, s) => a + s.value, 0)} centerLabel="sessions" height={240} /> : <Empty>No sessions recorded yet. Sessions appear after an enrolled agent sends an authenticated heartbeat.</Empty>}
        </Panel>
        <Panel title="Certificate alerts" aside={<button type="button" className="text-xs text-accent underline" onClick={() => go('certificates')}>Open</button>}>
          {data.certificates.agent_ca_provisioned === false && (
            <p className="mb-2 text-xs" style={{ color: 'var(--amber)' }}>
              The platform Agent CA is not provisioned yet, so no agent client certificate can be issued or trusted.
              An administrator must provision it (see the Certificates tab).
            </p>
          )}
          {certWarn ? <ul className="text-sm">{data.certificates.alerts.map((c) => <li key={c.cert_id}><St v={c.state} /> {c.subject} · {c.days_remaining} days</li>)}</ul> : <Empty>No certificates are expiring or expired.</Empty>}
          <p className="mt-3 text-xs text-text-secondary">Revocations: {Object.entries(data.revocations).map(([k, v]) => `${k.replace('REVOCATION_', '').toLowerCase()} ${v}`).join(' · ') || 'none'}</p>
        </Panel>
      </div>
      <Panel title="Recent operational events" aside={<button type="button" className="text-xs text-accent underline" onClick={() => go('audit')}>Audit trail</button>}>
        {data.recent_events.length ? <Table head={['#', 'Time', 'Event', 'Actor', 'Resource', 'Result']}>{data.recent_events.map((e) => <tr key={e.seq}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td>{e.event_type}</td><td className="text-xs">{e.actor}</td><td className="text-xs">{e.resource_kind ?? '-'}</td><td><St v={e.result} /></td></tr>)}</Table> : <Empty>No events yet.</Empty>}
      </Panel>
      <p className="text-xs text-text-secondary">Every number above is a count over stored records: {data.sources}.</p>
    </>
  );
}

function HealthTab({ ws }: { ws: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['ro', ws, 'health'], queryFn: () => opsApi.healthOverview(ws), refetchInterval: 15000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const names = new Map(data.controllers.map((c) => [c.controller_id, c.controller_name]));
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-3"><StatTile label="Authentication failures (24h)" value={data.authentication_failures_24h} tone="amber" /><StatTile label="Controllers" value={data.controllers.length} /><StatTile label="Endpoints" value={data.endpoints.length} tone="blue" /></div>
      <Panel title="Controllers"><Table head={['Name', 'Lifecycle', 'Observed', 'Health', 'Last check']}>{data.controllers.map((c) => <tr key={c.controller_id}><td>{c.controller_name}</td><td><St v={c.status} /></td><td><St v={c.observed_state} /></td><td><St v={c.health_status} /></td><td className="text-xs">{fmt(c.last_health_check)}</td></tr>)}</Table></Panel>
      <Panel title="Endpoints"><Table head={['Name', 'Status', 'Health', 'Last check']}>{data.endpoints.map((e) => <tr key={e.endpoint_id}><td>{e.endpoint_name}</td><td><St v={e.status} /></td><td><St v={e.health_status} /></td><td className="text-xs">{fmt(e.last_health_check)}</td></tr>)}</Table></Panel>
      <Panel title="Controller health timeline" subtitle="Most recent observations; each row is a stored probe result, not an estimate.">
        {data.controller_timeline.length ? <Table head={['Time', 'Controller', 'Result', 'Observed']}>{data.controller_timeline.slice(0, 30).map((t, i) => <tr key={i}><td className="text-xs">{fmt(t.checked_at)}</td><td>{names.get(t.controller_id) ?? t.controller_id.slice(0, 8)}</td><td><St v={t.overall} /></td><td><St v={t.observed_state} /></td></tr>)}</Table> : <Empty>No health observations yet. Start a controller to record the first one.</Empty>}
      </Panel>
      <Panel title="Failures and denials (24h)">{data.failures_24h.length ? <ul className="text-sm">{data.failures_24h.map((f) => <li key={f.event_type}>{f.event_type}: {f.n}</li>)}</ul> : <Empty>None.</Empty>}</Panel>
      <Panel title="Recent errors">{data.recent_errors.length ? <Table head={['Time', 'Event', 'Resource', 'Detail']}>{data.recent_errors.map((e) => <tr key={e.seq}><td className="text-xs">{fmt(e.occurred_at)}</td><td>{e.event_type}</td><td className="text-xs">{e.resource_kind} {(e.resource_id ?? '').slice(0, 8)}</td><td className="text-xs">{String(e.payload?.reason ?? e.payload?.error ?? '')}</td></tr>)}</Table> : <Empty>No recent errors.</Empty>}</Panel>
    </>
  );
}
