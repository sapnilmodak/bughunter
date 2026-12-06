'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Network } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { ConsoleHeader, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { FLEET_PERMISSIONS as P, fleetApi } from '@/lib/api/agent-fleet';
import { CapabilitiesTab } from './CapabilitiesTab';
import { DiagnosticsTab } from './DiagnosticsTab';
import { EnrollTab } from './EnrollTab';
import { FleetTab } from './FleetTab';
import { HealthTab } from './HealthTab';
import { AuditTab } from './AuditTab';
import { PoliciesTab } from './PoliciesTab';
import { UpdatesTab } from './UpdatesTab';

const TABS = [['overview', 'Overview'], ['fleet', 'Fleet'], ['enrollment', 'Enrollment'], ['policies', 'Policies'], ['capabilities', 'Capabilities'], ['diagnostics', 'Diagnostics'], ['updates', 'Updates'], ['health', 'Health'], ['audit', 'Audit']] as const;
type Tab = (typeof TABS)[number][0];
const HEALTH_COLOR: Record<string, string> = { online: 'var(--green)', healthy: 'var(--green)', degraded: 'var(--amber)', stale: 'var(--amber)', offline: 'var(--red)', revoked: 'var(--red)', never_seen: 'var(--muted)' };

export function AgentFleetApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const perm = usePermissions();
  const [tab, setTab] = useState<Tab>('overview');
  useEffect(() => {
    const sync = () => { const h = window.location.hash.replace('#', ''); if (TABS.some(([id]) => id === h)) setTab(h as Tab); };
    sync();
    window.addEventListener('hashchange', sync);                                   // back/forward and links to #policies etc. switch the tab
    return () => window.removeEventListener('hashchange', sync);
  }, []);
  const go = (t: string) => { setTab(t as Tab); try { window.history.replaceState(null, '', `#${t}`); } catch { /* ignore */ } };
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', TABS.find(([id]) => id === tab)?.[1] ?? '']}
        title="Agent Fleet"
        icon={Network}
        subtitle="Explicitly installed, authorized agents that report inventory and health and run only signed, allow-listed, non-destructive diagnostics. Every capability, policy and release is signed and audited; the agent re-validates all of it locally."
        pills={<><Pill tone="warn" dot>No shell, no scripts, no arbitrary tasking</Pill><Pill dot>Signed policies · mTLS · revocable</Pill></>}
        actions={<WorkspaceSelect ws={ws} setWs={setWs} list={list} />}
      />
      <TabRail ariaLabel="Agent fleet sections" active={tab} onChange={go} tabs={TABS.map(([id, label]) => ({ id, label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. <Link href="/workspaces" className="text-accent underline">Create one under Workspaces first.</Link></Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} go={go} />}
          {tab === 'fleet' && <FleetTab ws={ws} perm={perm} />}
          {tab === 'enrollment' && <EnrollTab ws={ws} perm={perm} />}
          {tab === 'policies' && <PoliciesTab ws={ws} perm={perm} />}
          {tab === 'capabilities' && <CapabilitiesTab ws={ws} perm={perm} />}
          {tab === 'diagnostics' && <DiagnosticsTab ws={ws} perm={perm} />}
          {tab === 'updates' && <UpdatesTab ws={ws} perm={perm} />}
          {tab === 'health' && <HealthTab ws={ws} />}
          {tab === 'audit' && <AuditTab ws={ws} />}
          {!perm.loading && !perm.has(P.read) && <p className="mt-3 text-xs text-text-secondary">Your role lacks {P.read}; data requests will be refused by the API.</p>}
        </main>
      )}
    </div>
  );
}

function Overview({ ws, go }: { ws: string; go: (t: string) => void }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['af', ws, 'overview'], queryFn: () => fleetApi.overview(ws), refetchInterval: 30000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const a = data.agents;
  const segs = Object.entries(a.by_health).map(([id, value]) => ({ id, label: id.replace(/_/g, ' '), value, color: HEALTH_COLOR[id] ?? 'var(--muted)' }));
  const pc = data.policy_compliance;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Enrolled agents" value={a.enrolled} hint={`${a.total} registered · ${a.revoked} revoked`} />
        <StatTile label="Online" value={a.online} tone="green" hint={`${a.offline} offline or stale · ${a.never_seen} never seen`} />
        <StatTile label="Degraded" value={a.degraded} tone="amber" hint="online but reporting degraded or unhealthy" />
        <StatTile label="Policy compliance" value={pc.percent === null ? '-' : `${pc.percent}%`} tone={pc.percent === 100 ? 'green' : 'amber'} hint={`${pc.with_valid_policy} of ${pc.enrolled} enrolled agents hold a valid signed policy`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Health by observation" aside={<button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('health')}>Open health</button>}>
          {segs.length ? <RadialWheel segments={segs} centerValue={a.total} centerLabel="agents" height={240} /> : <Empty>No agents registered yet.</Empty>}
        </Panel>
        <Panel title="Attention">
          <ul className="space-y-2 text-sm">
            <li>Pending enrollments: <b>{data.enrollments_pending}</b> <button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('enrollment')}>Enrollment</button></li>
            <li>Certificates expiring within {data.certificate_warning_days} days: <b>{data.certificate_warnings}</b></li>
            <li>Failed update targets: <b>{data.update_failures}</b> · deployments: {Object.entries(data.deployments).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none'} <button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('updates')}>Updates</button></li>
            <li>Diagnostics: {Object.entries(data.diagnostics).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none yet'} <button type="button" className="text-xs text-neon-cyan underline" onClick={() => go('diagnostics')}>Diagnostics</button></li>
          </ul>
        </Panel>
      </div>
      <p className="text-xs text-text-secondary">{data.sources}.</p>
    </>
  );
}
