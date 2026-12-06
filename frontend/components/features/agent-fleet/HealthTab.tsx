'use client';

import { useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { Panel, StatTile } from '@/components/console';
import { fmt } from '@/components/features/campaigns/common';
import { fleetApi as api } from '@/lib/api/agent-fleet';
import { St, Table, short } from './ui';

export function HealthTab({ ws }: { ws: string }) {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['af', ws, 'health'], queryFn: () => api.healthSummary(ws), refetchInterval: 30000 });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const r = data.resources;
  const tile = (label: string, k: 'cpu_pct' | 'mem_pct' | 'disk_pct') => <StatTile key={k} label={label} value={r[k] ? `${r[k]!.avg}%` : '-'} tone="blue" hint={r[k] ? `max ${r[k]!.max}% over ${r[k]!.samples} online agent(s)` : 'no online agent reported this'} />;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatTile label="Enrolled agents" value={data.agents_enrolled} />
        {tile('CPU (avg of last reports)', 'cpu_pct')}{tile('Memory (avg)', 'mem_pct')}{tile('Disk (avg)', 'disk_pct')}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Stale, offline or never seen">
          {data.stale_or_offline.length ? <Table head={['Agent', 'State', 'Last seen']}>{data.stale_or_offline.map((a) => <tr key={a.agent_id}><td className="font-mono text-xs">{short(a.agent_id, 12)}</td><td><St v={a.state} /></td><td className="text-xs">{fmt(a.last_seen_at)}</td></tr>)}</Table> : <Empty>Every enrolled agent is reporting.</Empty>}
        </Panel>
        <Panel title="Certificates expiring soon">
          {data.certificate_warnings.length ? <Table head={['Agent', 'Days left']}>{data.certificate_warnings.map((c) => <tr key={c.agent_id}><td className="font-mono text-xs">{short(c.agent_id, 12)}</td><td>{c.days_remaining}</td></tr>)}</Table> : <Empty>No certificate expires within the warning window.</Empty>}
        </Panel>
      </div>
      <Panel title="Agent versions in the fleet">
        {Object.keys(data.versions).length ? <ul className="flex flex-wrap gap-3 text-sm">{Object.entries(data.versions).map(([v, n]) => <li key={v}><b>{n}</b> × {v}</li>)}</ul> : <Empty>No enrolled agents.</Empty>}
      </Panel>
      <p className="text-xs text-text-secondary">{data.note}</p>
    </>
  );
}
