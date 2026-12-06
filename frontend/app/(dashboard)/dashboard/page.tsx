'use client';

import { useQuery } from '@tanstack/react-query';
import { dashboardApi } from '@/lib/api/dashboard';
import { analyticsApi } from '@/lib/api/analytics';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { renderText } from '@/lib/utils/formatters';
import { ConsoleHeader, Panel, Pill } from '@/components/console';
import {
  ChartSummary,
  EmptyState,
  KpiCard,
  Meter,
  SeverityBreakdown,
  StatusDot,
  TrendChart,
  halfDelta,
  relTime,
  shortDate,
  trendValue,
} from '@/components/overview';
import { DashboardCustomizer, LAYOUT_KEY, WidgetGrid } from '@/components/features/dashboard/DashboardCustomizer';
import { normalizeSections, type SectionId } from '@/components/features/dashboard/layout';
import { can, errorText } from '@/components/features/analytics/logic';
import { useAuthStore } from '@/lib/store/authStore';
import Link from 'next/link';
import { Activity, AlertTriangle, Shield, Target, Zap, Clock, Radar, TrendingUp, ScanLine, SlidersHorizontal } from 'lucide-react';
import { Fragment, useEffect, useState, type ReactNode } from 'react';

const AUTO_REFRESH_STORAGE_KEY = 'dashboard-auto-refresh';

function readStoredAutoRefreshPreference(): boolean {
  if (typeof window === 'undefined') return true;
  try {
    const stored = window.localStorage.getItem(AUTO_REFRESH_STORAGE_KEY);
    return stored === null ? true : stored === 'true';
  } catch {
    return true;
  }
}

const ACTION_COLOR: Record<string, string> = {
  completed: 'var(--green)',
  running: 'var(--accent)',
  failed: 'var(--red)',
};

export default function DashboardPage() {
  const [autoRefresh, setAutoRefreshState] = useState(true);
  const [isPageVisible, setIsPageVisible] = useState(true);
  const [customizing, setCustomizing] = useState(false);
  const user = useAuthStore((s) => s.user);
  // Widgets and layout are served under scans:read; roles without it get the default dashboard.
  const canCustomize = can(user, 'scans:read');

  // Saved section order and visibility. Until it loads (or if it fails) the default order is shown.
  const layout = useQuery({
    queryKey: LAYOUT_KEY,
    queryFn: () => dashboardApi.getLayout(),
    enabled: canCustomize,
  });
  const sections = normalizeSections(layout.data?.layout);

  useEffect(() => {
    setAutoRefreshState(readStoredAutoRefreshPreference());
  }, []);

  const setAutoRefresh = (value: boolean) => {
    setAutoRefreshState(value);
    try {
      window.localStorage.setItem(AUTO_REFRESH_STORAGE_KEY, String(value));
    } catch {
      /* ignore private-mode storage failures */
    }
  };

  useEffect(() => {
    const handleVisibilityChange = () => setIsPageVisible(document.visibilityState === 'visible');
    handleVisibilityChange();
    document.addEventListener('visibilitychange', handleVisibilityChange);
    return () => document.removeEventListener('visibilitychange', handleVisibilityChange);
  }, []);

  const pollingEnabled = autoRefresh && isPageVisible;

  const { data: stats, isLoading: statsLoading, refetch: refetchStats } = useQuery({
    queryKey: ['dashboard-stats'],
    queryFn: () => dashboardApi.getQuickStats(),
    refetchInterval: pollingEnabled ? 30000 : false,
  });

  const { data: activity, isLoading: activityLoading } = useQuery({
    queryKey: ['dashboard-activity'],
    queryFn: () => dashboardApi.getRecentActivity(8),
    refetchInterval: pollingEnabled ? 30000 : false,
  });

  const { data: riskScore } = useQuery({
    queryKey: ['risk-score'],
    queryFn: () => analyticsApi.getRiskScore(),
    refetchInterval: pollingEnabled ? 60000 : false,
  });

  const { data: vulnerabilityTrends, isLoading: trendsLoading } = useQuery({
    queryKey: ['vulnerability-trends'],
    queryFn: () => analyticsApi.getVulnerabilityTrends('30d'),
    refetchInterval: pollingEnabled ? 60000 : false,
  });

  const { data: dashboardAnalytics, isLoading: analyticsLoading } = useQuery({
    queryKey: ['dashboard-analytics'],
    queryFn: () => analyticsApi.getDashboard(),
    refetchInterval: pollingEnabled ? 60000 : false,
  });

  const { data: severityDist, isLoading: severityLoading } = useQuery({
    queryKey: ['severity-distribution'],
    queryFn: () => analyticsApi.getSeverityDistribution(),
    refetchInterval: pollingEnabled ? 60000 : false,
  });

  const dist: Record<string, number> = severityDist?.distribution || {};
  const severityTotal = ['critical', 'high', 'medium', 'low', 'info'].reduce((s, k) => s + (Number(dist[k]) || 0), 0);

  const trendList: any[] = vulnerabilityTrends?.trends || [];
  const trendSpark: number[] = trendList.map(trendValue);
  const trendPoints = trendList.map((t: any) => ({ label: shortDate(t.date), value: trendValue(t) }));
  const findingsDelta = halfDelta(trendSpark);

  const endpoints: any[] = (dashboardAnalytics?.top_vulnerable_endpoints || []).slice(0, 7);
  const endpointMax = Math.max(1, ...endpoints.map((e: any) => Number(e.count) || 0));

  const vulnTypes = Object.entries(dashboardAnalytics?.vulnerability_types || {})
    .map(([label, value]) => ({ label, value: Number(value) || 0 }))
    .sort((a, b) => b.value - a.value)
    .slice(0, 7);
  const vulnTypeMax = Math.max(1, ...vulnTypes.map((v) => v.value));

  const riskLevel = renderText(riskScore?.organization_risk_level || riskScore?.risk_level, 'minimal');
  const riskValue = Math.round(riskScore?.organization_risk_score ?? riskScore?.risk_score ?? 0);
  const riskTone = riskValue >= 70 ? 'var(--red)' : riskValue >= 40 ? 'var(--amber)' : 'var(--green)';
  const highShare = stats?.total_findings
    ? Math.round(((stats.high_severity_findings || 0) / stats.total_findings) * 100)
    : 0;

  const totalScans = stats?.total_scans || 0;
  const pipeline = [
    { id: 'total', label: 'Total scans', value: totalScans, color: 'var(--accent)' },
    { id: 'completed', label: 'Completed', value: stats?.completed_scans || 0, color: 'var(--green)' },
    { id: 'active', label: 'Active now', value: stats?.active_scans || 0, color: 'var(--blue)' },
  ];
  const completionRate = totalScans ? Math.round(((stats?.completed_scans || 0) / totalScans) * 100) : 0;

  const activities: any[] = activity?.activities || [];
  // Never show 0 for figures that have not arrived or failed to load.
  const dash = statsLoading || !stats ? '—' : undefined;

  const blocks: Record<SectionId, ReactNode> = {
    kpis: (
      <div className="ov-kpis">
        <KpiCard
          label="Total scans"
          value={dash ?? totalScans.toLocaleString()}
          icon={Target}
          tone="var(--accent)"
          foot={`${stats?.completed_scans || 0} completed · ${completionRate}%`}
          href="/scans"
        />
        <KpiCard
          label="Active scans"
          value={dash ?? (stats?.active_scans || 0).toLocaleString()}
          icon={Activity}
          tone="var(--blue)"
          foot={stats?.active_scans ? 'Running now' : 'Nothing running'}
        />
        <KpiCard
          label="Total findings"
          value={dash ?? (stats?.total_findings || 0).toLocaleString()}
          icon={AlertTriangle}
          tone="var(--amber)"
          spark={trendSpark.length > 1 ? trendSpark : undefined}
          delta={findingsDelta ? { text: findingsDelta.text, good: findingsDelta.pct === 0 ? null : findingsDelta.pct < 0 } : null}
          foot={findingsDelta ? 'vs prior half of 30d' : `${dist.high || 0} high severity`}
        />
        <KpiCard
          label="Critical / High"
          value={dash ?? (stats?.high_severity_findings || 0).toLocaleString()}
          icon={Shield}
          tone="var(--red)"
          delta={{ text: `${highShare}%`, good: highShare > 25 ? false : null }}
          foot="of all findings"
        />
        <KpiCard
          label="Risk score"
          value={riskValue}
          unit="/100"
          icon={TrendingUp}
          tone={riskTone}
          foot={`${riskLevel} posture`}
        />
      </div>
    ),
    trend: (
      <div className="ov-grid-2 ov-grid-wide">
        <Panel
          title="Findings trend"
          icon={TrendingUp}
          aside={<span>Last 30 days</span>}
        >
          {trendsLoading ? (
            <div className="flex items-center justify-center py-16">
              <LoadingSpinner />
            </div>
          ) : trendPoints.length > 1 ? (
            <>
              <TrendChart points={trendPoints} height={232} />
              <ChartSummary values={trendSpark} />
            </>
          ) : (
            <EmptyState icon={TrendingUp} text="No trend data yet. Findings over time appear after your first completed scans." href="/scans" action="Start a scan" />
          )}
        </Panel>

        <Panel title="Findings by severity" icon={Shield} aside={<span>{severityTotal.toLocaleString()} total</span>}>
          {severityLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : severityTotal === 0 ? (
            <EmptyState icon={Shield} text="No validated findings yet." href="/scans" action="Run a scan" />
          ) : (
            <SeverityBreakdown counts={dist} />
          )}
        </Panel>
      </div>
    ),
    breakdown: (
      <div className="ov-grid-2">
        <Panel title="Riskiest endpoints" icon={Target} aside={<span>{endpoints.length} endpoints</span>}>
          {analyticsLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : endpoints.length === 0 ? (
            <EmptyState icon={Target} text="No vulnerable endpoints found." />
          ) : (
            <div className="ov-table-wrap">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th className="num">Findings</th>
                    <th aria-label="Share" style={{ width: 90 }} />
                  </tr>
                </thead>
                <tbody>
                  {endpoints.map((ep: any, i: number) => {
                    const name = renderText(ep.endpoint, 'Unknown endpoint');
                    return (
                      <tr key={i}>
                        <td className="trunc" title={name}>
                          <span className="ov-mono" style={{ color: 'var(--text)' }}>{name}</span>
                        </td>
                        <td className="num">{(ep.count || 0).toLocaleString()}</td>
                        <td><Meter value={Number(ep.count) || 0} max={endpointMax} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel title="Top vulnerability types" icon={AlertTriangle} aside={<span>{vulnTypes.length} types</span>}>
          {analyticsLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : vulnTypes.length === 0 ? (
            <EmptyState icon={AlertTriangle} text="No vulnerability types recorded yet." />
          ) : (
            <div className="ov-table-wrap">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th style={{ width: 36 }}>#</th>
                    <th>Type</th>
                    <th className="num">Count</th>
                    <th aria-label="Share" style={{ width: 90 }} />
                  </tr>
                </thead>
                <tbody>
                  {vulnTypes.map((v, i) => (
                    <tr key={v.label}>
                      <td><span className="ov-rank">{i + 1}</span></td>
                      <td className="trunc" title={v.label}>{v.label}</td>
                      <td className="num">{v.value.toLocaleString()}</td>
                      <td><Meter value={v.value} max={vulnTypeMax} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>
    ),
    activity: (
      <div className="ov-grid-2 ov-grid-wide-r">
        <Panel title="Scan pipeline" icon={ScanLine} aside={<span>{completionRate}% completed</span>}>
          {totalScans === 0 && !statsLoading ? (
            <EmptyState icon={ScanLine} text="No scans yet. Launch your first scan to populate the pipeline." href="/scans" action="Start a scan" />
          ) : (
            <div className="ov-pipe">
              {pipeline.map((p) => (
                <div className="ov-pipe-row" key={p.id}>
                  <span style={{ color: 'var(--muted)' }}>{p.label}</span>
                  <Meter value={p.value} max={Math.max(1, totalScans)} color={p.color} />
                  <span className="n">{p.value.toLocaleString()}</span>
                </div>
              ))}
              <div className="ov-pipe-row" style={{ borderTop: '1px solid var(--border)', paddingTop: 12 }}>
                <span style={{ color: 'var(--muted)' }}>Findings</span>
                <span style={{ color: 'var(--muted)', fontSize: 12 }}>
                  {(stats?.total_findings || 0).toLocaleString()} across {totalScans.toLocaleString()} scans
                </span>
                <span className="n">{severityTotal.toLocaleString()}</span>
              </div>
            </div>
          )}
        </Panel>

        <Panel
          title="Recent activity"
          icon={Clock}
          aside={<span>{activity?.count || 0} events</span>}
        >
          {activityLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : activities.length > 0 ? (
            <div className="ov-table-wrap">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Target</th>
                    <th>Scan</th>
                    <th className="num">When</th>
                  </tr>
                </thead>
                <tbody>
                  {activities.map((item: any, index: number) => {
                    const action = String(item.action || '').toLowerCase();
                    const color = ACTION_COLOR[action] || 'var(--amber)';
                    const target = renderText(item.target, 'Unknown target');
                    const href = item.scan_id ? `/scans/${item.scan_id}` : '/scans';
                    return (
                      <tr key={index}>
                        <td style={{ whiteSpace: 'nowrap' }}>
                          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                            <StatusDot color={color} pulse={action === 'running'} />
                            <span style={{ textTransform: 'capitalize' }}>{item.action}</span>
                          </span>
                        </td>
                        <td className="trunc" title={target}>
                          <Link href={href}>{target}</Link>
                        </td>
                        <td><span className="ov-mono">{renderText(item.scan_id, 'N/A').substring(0, 8)}</span></td>
                        <td className="num" style={{ color: 'var(--muted)' }}>{relTime(item.timestamp)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={Activity} text="No recent activity" href="/scans" action="Start a scan" />
          )}
        </Panel>
      </div>
    ),
    widgets: canCustomize ? <WidgetGrid onCustomize={() => setCustomizing(true)} /> : null,
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Dashboards', 'Command Center']}
        title="Security Command Center"
        icon={Radar}
        subtitle="Real-time security intelligence — scan pipeline, validated findings, and organizational risk."
        pills={
          <>
            <Pill tone="live" dot>
              Live
            </Pill>
            <Pill tone={riskValue >= 70 ? 'warn' : 'accent'}>Risk {riskLevel}</Pill>
          </>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-expanded={customizing}
            disabled={!canCustomize}
            title={canCustomize ? undefined : 'Customizing the dashboard needs the scans:read permission'}
            onClick={() => setCustomizing((v) => !v)}
            className={`inline-flex min-h-10 items-center gap-2 rounded-lg border px-4 py-2 text-sm font-medium transition-colors ${
              customizing ? 'border-accent/60 bg-accent/10 text-accent' : 'border-theme text-text-secondary hover:border-theme-hover'
            }`}
          >
            <SlidersHorizontal className="h-4 w-4" aria-hidden />
            {customizing ? 'Close customize' : 'Customize'}
          </button>
          <button
            onClick={() => {
              setAutoRefresh(!autoRefresh);
              refetchStats();
            }}
            className={`inline-flex min-h-10 items-center gap-2 rounded-lg border px-4 py-2 text-sm font-medium transition-colors ${
              autoRefresh
                ? 'border-accent/60 bg-accent/10 text-accent'
                : 'border-theme text-text-secondary hover:border-theme-hover'
            }`}
          >
            <Zap className="h-4 w-4" aria-hidden />
            {autoRefresh ? 'Auto-refresh on' : 'Auto-refresh off'}
          </button>
          </div>
        }
      />

      {layout.isError && (
        <p role="alert" style={{ fontSize: 13, color: 'var(--amber)' }}>
          Your saved layout could not be loaded, so the default is shown. {errorText(layout.error)}
        </p>
      )}
      {customizing && <DashboardCustomizer saved={sections} />}

      {sections.filter((s) => s.visible).map((s) => <Fragment key={s.id}>{blocks[s.id]}</Fragment>)}
    </div>
  );
}
