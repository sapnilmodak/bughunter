'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ShieldCheck } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox, usePermissions } from '@/components/features/platform-audit/shared';
import { ConsoleHeader, Panel, Pill, RadialWheel, StatTile, TabRail } from '@/components/console';
import { VALIDATION_PERMISSIONS as P, validationApi } from '@/lib/api/validation';
import { WorkspaceSelect, fmt, useWorkspace } from '@/components/features/campaigns/common';
import { ModulesTab } from './ModulesTab';
import { CompatibilityTab, PlansTab } from './PlansTab';
import { AuditTab, PublishersTab, ResultsTab } from './ResultsTab';
import { St, Table } from './ui';

const TABS = [['overview', 'Overview'], ['modules', 'Modules'], ['compatibility', 'Compatibility'], ['plans', 'Plans'], ['results', 'Results'], ['publishers', 'Publishers'], ['audit', 'Audit']] as const;
type Tab = (typeof TABS)[number][0];

export function ValidationApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const perm = usePermissions();
  const [tab, setTab] = useState<Tab>('overview');
  useEffect(() => { const h = window.location.hash.replace('#', ''); if (TABS.some(([id]) => id === h)) setTab(h as Tab); }, []);
  const go = (t: string) => { setTab(t as Tab); try { window.history.replaceState(null, '', `#${t}`); } catch { /* ignore */ } };
  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', TABS.find(([id]) => id === tab)?.[1] ?? '']}
        title="Security Validation"
        icon={ShieldCheck}
        subtitle="Signed, reviewed, non-destructive validation modules. Modules only parameterise reviewed platform adapters; every run is scoped to an active campaign, re-verified at execution time and recorded as an append-only result."
        pills={<><Pill tone="warn" dot>Non-destructive</Pill><Pill dot>Signed modules</Pill></>}
        actions={<WorkspaceSelect ws={ws} setWs={setWs} list={list} />}
      />
      <TabRail ariaLabel="Validation sections" active={tab} onChange={go} tabs={TABS.map(([id, label]) => ({ id, label }))} />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available.</Empty></GlassCard> : (
        <main>
          {tab === 'overview' && <Overview ws={ws} go={go} />}
          {tab === 'modules' && <ModulesTab ws={ws} perm={perm} />}
          {tab === 'compatibility' && <CompatibilityTab ws={ws} />}
          {tab === 'plans' && <PlansTab ws={ws} perm={perm} />}
          {tab === 'results' && <ResultsTab ws={ws} />}
          {tab === 'publishers' && <PublishersTab ws={ws} perm={perm} />}
          {tab === 'audit' && <AuditTab ws={ws} perm={perm} />}
          {!perm.loading && !perm.has(P.read) && <p className="mt-3 text-xs text-text-secondary">Your role lacks {P.read}; data requests will be refused by the API.</p>}
        </main>
      )}
    </div>
  );
}

const COLORS: Record<string, string> = { VALIDATED: 'var(--green)', NOT_REPRODUCED: 'var(--muted)', INCONCLUSIVE: 'var(--amber)', PRECONDITION_FAILED: 'var(--amber)', BLOCKED_BY_POLICY: 'var(--red)', EXECUTION_FAILED: 'var(--red)', CANCELLED: 'var(--muted)' };

function Overview({ ws, go }: { ws: string; go: (t: string) => void }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['vm', ws, 'overview'], queryFn: () => validationApi.overview(ws), refetchInterval: 20000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const outcomes = Object.entries(data.results.by_status).map(([id, value]) => ({ id, label: id.replace(/_/g, ' ').toLowerCase(), value, color: COLORS[id] ?? 'var(--muted)' }));
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Modules registered" value={data.modules.registered} hint={`${data.modules.versions} versions · ${data.modules.approved_or_active} approved or active`} />
        <StatTile label="Awaiting review" value={data.modules.pending_review} tone="amber" hint={`${data.modules.revoked} revoked`} />
        <StatTile label="Plans" value={data.plans.total} tone="blue" hint={Object.entries(data.plans.by_status).map(([k, v]) => `${v} ${k}`).join(' · ') || 'none yet'} />
        <StatTile label="Results" value={data.results.total} tone="green" hint={`${data.results.completed} conclusive · ${data.results.inconclusive} inconclusive · ${data.results.blocked_by_policy} blocked`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Results by outcome" subtitle={`${data.publishers} trusted publisher(s)`}>
          {outcomes.length ? <RadialWheel segments={outcomes} centerValue={data.results.total} centerLabel="results" height={240} /> : <Empty>No validation has run yet.</Empty>}
        </Panel>
        <Panel title="Platform adapters" subtitle="The only code that can run. Modules cannot add adapters.">
          <Table head={['Adapter', 'Network', 'Categories']}>{data.adapters.map((a) => <tr key={a.adapter_id}><td title={a.description}>{a.adapter_id}</td><td>{a.network ? 'one authorised host' : 'offline'}</td><td className="text-xs">{a.categories.join(', ')}</td></tr>)}</Table>
        </Panel>
      </div>
      <Panel title="Recent events" aside={<button type="button" className="text-xs text-accent underline" onClick={() => go('audit')}>Audit trail</button>}>
        {data.recent_events.length ? <Table head={['#', 'Time', 'Event', 'Actor', 'Result']}>{data.recent_events.map((e) => <tr key={e.seq}><td>{e.seq}</td><td className="text-xs">{fmt(e.occurred_at)}</td><td>{e.event_type}</td><td className="text-xs">{e.actor}</td><td><St v={e.result} /></td></tr>)}</Table> : <Empty>No events visible to your role, or none yet.</Empty>}
      </Panel>
      <p className="text-xs text-text-secondary">Every number is a count over stored records: {data.sources}.</p>
    </>
  );
}
