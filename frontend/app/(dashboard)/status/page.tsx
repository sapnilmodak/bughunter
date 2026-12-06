'use client';

import { ConsoleHeader } from '@/components/console';
import { useQuery } from '@tanstack/react-query';
import { statusApi, OOBListenerChannelStatus } from '@/lib/api/status';
import { Activity, Server, CheckCircle2, AlertTriangle, XCircle, Radio, RefreshCw, Cpu, Database } from 'lucide-react';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Btn, Dot, LoadingBlock, Panel, Tag, type Tone } from '@/components/admin/AdminKit';

type Health = 'healthy' | 'degraded' | 'down' | 'unknown';

function healthTone(h: Health): Tone {
  return h === 'healthy' ? 'green' : h === 'degraded' ? 'amber' : h === 'down' ? 'red' : 'neutral';
}

function normalise(value?: string | null): Health {
  const v = (value || '').toLowerCase();
  if (['healthy', 'ok', 'up', 'running', 'ready', 'pass'].includes(v)) return 'healthy';
  if (['degraded', 'warning', 'partial', 'slow'].includes(v)) return 'degraded';
  if (['down', 'error', 'failed', 'unhealthy', 'fail'].includes(v)) return 'down';
  return 'unknown';
}

function formatUptime(seconds: number): string {
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`;
}

interface ServiceRow {
  name: string;
  detail: string;
  health: Health;
  label: string;
  icon: typeof Server;
}

function oobRow(label: string, channel?: OOBListenerChannelStatus): ServiceRow | null {
  if (!channel) return null;
  const running = Boolean(channel.running);
  return {
    name: `OOB ${label} listener`,
    detail: `${channel.host}:${channel.port}${channel.suffix ? ` · ${channel.suffix}` : ''}${!channel.enabled ? ' · not enabled' : ''}`,
    health: running ? 'healthy' : channel.enabled ? 'down' : 'unknown',
    label: running ? 'running' : channel.enabled ? 'stopped' : 'disabled',
    icon: Radio,
  };
}

export default function StatusPage() {
  const { data: systemStatus, isLoading: statusLoading, isError: statusError, refetch: refetchStatus, isFetching } = useQuery({
    queryKey: ['system-status'],
    queryFn: () => statusApi.getStatus(),
  });

  const { data: health } = useQuery({ queryKey: ['system-health'], queryFn: () => statusApi.health(), retry: 1 });
  const { data: stats, isLoading: statsLoading } = useQuery({
    queryKey: ['system-stats'],
    queryFn: () => statusApi.getStats(),
  });

  const { data: oobStatus, isLoading: oobLoading, isError: oobError } = useQuery({
    queryKey: ['oob-listener-status'],
    queryFn: () => statusApi.getOobStatus(),
    retry: 1,
  });

  // The API may omit status, version and uptime: derive what can be derived and show n/a for the rest instead of undefined.
  const running = (systemStatus as any)?.worker_stats?.running;
  const statusText = systemStatus?.status ?? (running === false ? 'degraded' : running ? 'healthy' : 'unknown');
  const overall: Health = statusError ? 'down' : normalise(statusText);
  const version = systemStatus?.version ?? health?.version;

  const services: ServiceRow[] = [
    { name: 'API server', detail: health?.timestamp ? `Last health probe ${new Date(health.timestamp * 1000).toLocaleTimeString()}` : 'Health endpoint', health: health ? normalise(health.status) : statusError ? 'down' : 'unknown', label: health?.status || (statusError ? 'unreachable' : 'unknown'), icon: Server },
    { name: 'Scan workers', detail: running === undefined ? 'No worker stats reported' : `${systemStatus?.active_scans ?? 0} active scan${systemStatus?.active_scans === 1 ? '' : 's'}`, health: running === undefined ? 'unknown' : running ? 'healthy' : 'degraded', label: running === undefined ? 'unknown' : running ? 'running' : 'stopped', icon: Cpu },
    ...[oobRow('HTTP', oobStatus?.http_listener), oobRow('DNS', oobStatus?.dns_listener), oobRow('SMTP', oobStatus?.smtp_listener), oobRow('LDAP', oobStatus?.ldap_listener)].filter((r): r is ServiceRow => Boolean(r)),
  ];
  const problem = services.filter((s) => s.health === 'down' || s.health === 'degraded');
  const loading = statusLoading || statsLoading;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'System Status']}
        title="System Status"
        icon={Server}
        subtitle="Monitor system health and performance"
        actions={
          <Btn icon={RefreshCw} onClick={() => refetchStatus()} loading={isFetching && !loading}>
            Refresh
          </Btn>
        }
      />

      {loading ? (
        <LoadingBlock cells={5} rows={5} cols={4} />
      ) : (
        <>
          {overall === 'healthy' && problem.length === 0 ? (
            <div className="adm-incident" data-tone="green" role="status">
              <CheckCircle2 aria-hidden />
              <div>
                <h2>All systems operational</h2>
                <p>API, workers and listeners are reporting healthy.</p>
              </div>
            </div>
          ) : (
            <div className="adm-incident" data-tone={overall === 'down' ? 'red' : undefined} role="alert">
              {overall === 'down' ? <XCircle aria-hidden /> : <AlertTriangle aria-hidden />}
              <div>
                <h2>{overall === 'down' ? 'Service disruption' : overall === 'unknown' ? 'Status unavailable' : 'Degraded performance'}</h2>
                <p>
                  {statusError
                    ? 'The status endpoint did not respond. Figures below may be stale.'
                    : problem.length > 0
                      ? `${problem.length} component${problem.length === 1 ? '' : 's'} need attention: ${problem.map((p) => p.name).join(', ')}.`
                      : 'The platform has not reported a definitive health state.'}
                </p>
              </div>
            </div>
          )}

          <div className="adm-health">
            <div className="adm-tile">
              <div className="adm-tile-top">
                <span className="adm-tile-label">Status</span>
                <Dot tone={healthTone(overall)} pulse={overall === 'healthy'}>{' '}</Dot>
              </div>
              <div className="adm-tile-val">{statusText}</div>
              <div className="adm-tile-sub">{version ? <Tag>v{version}</Tag> : 'Version not reported'}</div>
            </div>
            <div className="adm-tile">
              <div className="adm-tile-top"><span className="adm-tile-label">Active scans</span><Activity size={15} className="tz-muted" aria-hidden /></div>
              <div className="adm-tile-val">{systemStatus?.active_scans ?? 'n/a'}</div>
              <div className="adm-tile-sub">Running right now</div>
            </div>
            <div className="adm-tile">
              <div className="adm-tile-top"><span className="adm-tile-label">Total scans</span><Database size={15} className="tz-muted" aria-hidden /></div>
              <div className="adm-tile-val">{systemStatus?.total_scans?.toLocaleString?.() ?? 'n/a'}</div>
              <div className="adm-tile-sub">{stats ? `${stats.completed_scans.toLocaleString()} completed` : 'All time'}</div>
            </div>
            <div className="adm-tile">
              <div className="adm-tile-top"><span className="adm-tile-label">Uptime</span><Server size={15} className="tz-muted" aria-hidden /></div>
              <div className="adm-tile-val">{typeof systemStatus?.uptime === 'number' ? formatUptime(systemStatus.uptime) : 'n/a'}</div>
              <div className="adm-tile-sub">Since last restart</div>
            </div>
          </div>

          <Panel title="Services" sub="Per-component health" flush>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '640px' }}>
                <thead>
                  <tr>
                    <th>Component</th>
                    <th>Status</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {services.map((s) => {
                    const Icon = s.icon;
                    return (
                      <tr key={s.name}>
                        <td>
                          <div className="adm-ident">
                            <Icon size={15} className="tz-muted" aria-hidden />
                            <span className="tz-cell-title">{s.name}</span>
                          </div>
                        </td>
                        <td><Dot tone={healthTone(s.health)} pulse={s.health === 'degraded'}>{s.label}</Dot></td>
                        <td><span className="tz-cell-sub tz-mono" style={{ marginTop: 0 }}>{s.detail}</span></td>
                      </tr>
                    );
                  })}
                  {oobLoading && (
                    <tr><td colSpan={3}><span className="tz-cell-sub" style={{ marginTop: 0 }}>Loading listener status…</span></td></tr>
                  )}
                  {oobError && (
                    <tr><td colSpan={3}><span className="tz-cell-sub" style={{ marginTop: 0 }}>Could not load OOB status from `/attack-intelligence/oob/status`.</span></td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </Panel>

          {stats ? (
            <Panel title="Statistics" sub="Scan outcomes across the platform" flush>
              <div className="tz-strip" style={{ border: 0, borderRadius: 0 }}>
                <div className="tz-strip-cell"><div className="tz-strip-label">Completed scans</div><div className="tz-strip-value">{stats.completed_scans.toLocaleString()}</div></div>
                <div className="tz-strip-cell"><div className="tz-strip-label">Failed scans</div><div className="tz-strip-value" style={{ color: stats.failed_scans ? 'var(--red)' : undefined }}>{stats.failed_scans.toLocaleString()}</div></div>
                <div className="tz-strip-cell"><div className="tz-strip-label">Total findings</div><div className="tz-strip-value">{stats.total_findings.toLocaleString()}</div></div>
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Success rate</div>
                  <div className="tz-strip-value">{Math.round(stats.success_rate)}%</div>
                  <div className="tz-meter" style={{ marginTop: 8 }}><i style={{ width: `${Math.min(100, Math.max(0, stats.success_rate))}%`, ['--st' as string]: 'var(--green)' }} /></div>
                </div>
              </div>
            </Panel>
          ) : (
            <div className="adm-panel"><EmptyBlock icon={Activity} title="No statistics yet" text="Scan statistics appear once the first scan has run." /></div>
          )}
        </>
      )}
    </div>
  );
}
