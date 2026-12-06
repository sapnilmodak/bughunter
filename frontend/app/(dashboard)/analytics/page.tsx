'use client';

import { ConsoleHeader, Panel, Segmented, TabRail } from '@/components/console';
import {
  ChartsView,
  CompareView,
  PerformanceView,
  PostureView,
  RiskView,
  SurfaceView,
  TrendsView,
} from '@/components/features/analytics/InsightViews';
import { errorText, rank } from '@/components/features/analytics/logic';
import { useQuery } from '@tanstack/react-query';
import { analyticsApi } from '@/lib/api/analytics';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import {
  ChartSummary,
  EmptyState,
  KpiCard,
  Meter,
  RiskMeter,
  SeverityBreakdown,
  TrendChart,
  halfDelta,
  shortDate,
  trendValue,
} from '@/components/overview';
import { TrendingUp, AlertTriangle, Shield, BarChart3, Target, CheckCircle2, Eraser } from 'lucide-react';
import { useEffect, useState } from 'react';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'charts', label: 'Charts' },
  { id: 'compare', label: 'Compare scans' },
  { id: 'posture', label: 'Compliance and remediation' },
  { id: 'surface', label: 'Attack surface and coverage' },
  { id: 'risk', label: 'Exploitability, CVSS, CWE' },
  { id: 'performance', label: 'Performance' },
  { id: 'trends', label: 'Trends and export' },
];

const TAB_VIEWS: Record<string, () => React.ReactNode> = {
  charts: () => <ChartsView />,
  compare: () => <CompareView />,
  posture: () => <PostureView />,
  surface: () => <SurfaceView />,
  risk: () => <RiskView />,
  performance: () => <PerformanceView />,
  trends: () => <TrendsView />,
};

export default function AnalyticsPage() {
  const [tab, setTab] = useState('overview');
  useEffect(() => {
    // ?tab=charts deep link, read after mount so server and client markup match.
    const requested = new URLSearchParams(window.location.search).get('tab');
    if (requested && TABS.some((t) => t.id === requested)) setTab(requested);
  }, []);
  const selectTab = (id: string) => {
    setTab(id);
    window.history.replaceState(null, '', id === 'overview' ? window.location.pathname : `?tab=${id}`);
  };
  const rail = <TabRail tabs={TABS} active={tab} onChange={selectTab} ariaLabel="Analytics views" />;
  const overview = tab === 'overview';

  const [selectedPeriod, setSelectedPeriod] = useState<'7d' | '30d' | '90d' | '1y'>('30d');

  const { data: dashboard, isLoading: dashboardLoading, error: dashboardError } = useQuery({
    queryKey: ['analytics-dashboard'],
    queryFn: () => analyticsApi.getDashboard(),
    enabled: overview,
    refetchInterval: 60000, // Auto-refresh every minute
  });

  const { data: complianceData } = useQuery({
    queryKey: ['analytics-compliance'],
    queryFn: () => analyticsApi.getCompliance(),
    enabled: overview,
  });

  const { data: riskScore, isLoading: riskLoading } = useQuery({
    queryKey: ['analytics-risk-score'],
    queryFn: () => analyticsApi.getRiskScore(),
    enabled: overview,
    refetchInterval: 60000,
  });

  const { data: severityDistribution, isLoading: severityLoading } = useQuery({
    queryKey: ['analytics-severity-distribution'],
    queryFn: () => analyticsApi.getSeverityDistribution(),
    enabled: overview,
    refetchInterval: 60000,
  });

  const { data: vulnerabilityTrends, isLoading: trendsLoading } = useQuery({
    queryKey: ['analytics-vulnerability-trends', selectedPeriod],
    queryFn: () => analyticsApi.getVulnerabilityTrends(selectedPeriod),
    enabled: overview,
    refetchInterval: 60000,
  });

  const { data: owaspTop10, isLoading: owaspLoading } = useQuery({
    queryKey: ['analytics-owasp-top10'],
    queryFn: () => analyticsApi.getOWASPTop10(),
    enabled: overview,
    refetchInterval: 60000,
  });

  const { data: fpData, isLoading: fpLoading, isError: fpError } = useQuery({
    queryKey: ['analytics-false-positives'],
    queryFn: () => analyticsApi.getFalsePositives(),
    enabled: overview,
    refetchInterval: 120000,
    retry: false,
  });
  const header = (actions?: React.ReactNode) => (
    <ConsoleHeader
      crumbs={['Console', 'Analytics']}
      title="Analytics"
      icon={BarChart3}
      subtitle="Security metrics and insights across all scans."
      actions={actions}
    />
  );

  const ActiveView = TAB_VIEWS[tab];
  if (ActiveView) {
    return (
      <div className="console-stack">
        {header()}
        {rail}
        {ActiveView()}
      </div>
    );
  }

  if (dashboardLoading) {
    return (
      <div className="console-stack">
        {header()}
        {rail}
        <div className="flex items-center justify-center py-12">
          <LoadingSpinner size="lg" />
        </div>
      </div>
    );
  }

  if (dashboardError) {
    return (
      <div className="console-stack">
        {header()}
        {rail}
        <Panel>
          <EmptyState icon={AlertTriangle} text={`Could not load the analytics overview. ${errorText(dashboardError)}`} />
        </Panel>
      </div>
    );
  }

  const trendList: any[] = vulnerabilityTrends?.trends || [];
  const timelineValues = trendList.map(trendValue);
  const timelinePoints = trendList.map((t: any) => ({ label: shortDate(t.date), value: trendValue(t) }));
  const delta = halfDelta(timelineValues);

  const sev = dashboard?.findings_by_severity || {};
  // /analytics/risk-score without a scan id returns organization_* fields, or { error } on failure.
  const rawRisk = riskScore?.organization_risk_score;
  const riskKnown = typeof rawRisk === 'number';
  const riskValue = riskKnown ? Math.round(rawRisk) : 0;
  const riskLevel: string = riskScore?.organization_risk_level || (riskLoading ? 'Calculating...' : 'Unavailable');
  const riskTone = riskValue >= 70 ? 'var(--red)' : riskValue >= 40 ? 'var(--amber)' : 'var(--green)';
  const compliance = complianceData && complianceData.total_findings > 0 ? complianceData.compliance_score : null;
  // The server returns { owasp_top10: { category: count }, total_findings }.
  const owaspRows = rank(owaspTop10?.owasp_top10).map((r) => ({ category: r.label, count: r.value }));
  const owaspMax = Math.max(1, ...owaspRows.map((r) => r.count));
  const owaspTotal = owaspRows.reduce((s, r) => s + r.count, 0);
  const fpRate = Number(fpData?.false_positive_rate) || 0;
  const fpTone = fpRate < 10 ? 'var(--green)' : fpRate < 30 ? 'var(--amber)' : 'var(--red)';
  const fpTypes: Array<[string, number]> = Object.entries(fpData?.false_positives_by_type || {}).map(([k, v]) => [k, Number(v) || 0] as [string, number]).sort((a, b) => b[1] - a[1]);

  return (
    <div className="console-stack">
      {header(
        <Segmented
          size="sm"
          value={selectedPeriod}
          onChange={setSelectedPeriod}
          options={(['7d', '30d', '90d', '1y'] as const).map((p) => ({ id: p, label: p }))}
        />
      )}
      {rail}

      <div className="ov-kpis">
        <KpiCard
          label="Total vulnerabilities"
          value={(dashboard?.total_findings ?? 0).toLocaleString()}
          icon={AlertTriangle}
          tone="var(--amber)"
          spark={timelineValues.length > 1 ? timelineValues : undefined}
          delta={delta ? { text: delta.text, good: delta.pct === 0 ? null : delta.pct < 0 } : null}
          foot={delta ? `vs prior half of ${selectedPeriod}` : 'Across all scans'}
        />
        <KpiCard
          label="Critical findings"
          value={(sev.critical || 0).toLocaleString()}
          icon={Shield}
          tone="var(--red)"
          foot={sev.critical ? 'Requires immediate attention' : 'None open'}
        />
        <KpiCard
          label="Risk score"
          value={riskKnown ? riskValue : '-'}
          unit={riskKnown ? '/100' : undefined}
          icon={Target}
          tone={riskTone}
          foot={riskLevel}
        />
        <KpiCard
          label="Compliance score"
          value={compliance ?? '-'}
          unit={compliance === null ? undefined : '/100'}
          icon={CheckCircle2}
          tone="var(--green)"
          foot={compliance === null ? 'No findings to score' : 'Severity-based heuristic'}
        />
      </div>

      <div className="ov-grid-2 ov-grid-wide-r">
        <Panel title="Overall risk" icon={Target} aside={<span>{riskLevel}</span>}>
          {riskLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : !riskKnown ? (
            <EmptyState icon={Target} text={riskScore?.error ? String(riskScore.error) : 'The risk score is unavailable.'} />
          ) : (
            <div className="ov-gauge-wrap" style={{ padding: '8px 0 4px' }}>
              <RiskMeter value={riskValue} />
              <p style={{ fontSize: 12, color: 'var(--muted)' }}>Overall risk score</p>
            </div>
          )}
        </Panel>

        <Panel title="Severity distribution" icon={BarChart3}>
          {severityLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : (
            <SeverityBreakdown counts={severityDistribution?.distribution || {}} />
          )}
        </Panel>
      </div>

      <Panel title="Vulnerability timeline" icon={TrendingUp} aside={<span>Last {selectedPeriod}</span>}>
        {trendsLoading ? (
          <div className="flex items-center justify-center py-16">
            <LoadingSpinner />
          </div>
        ) : timelinePoints.length > 1 ? (
          <>
            <TrendChart points={timelinePoints} height={260} />
            <ChartSummary values={timelineValues} />
          </>
        ) : (
          <EmptyState icon={TrendingUp} text="No timeline data available for this period." href="/scans" action="Start a scan" />
        )}
      </Panel>

      {owaspTop10 && (
        <Panel title="OWASP Top 10" icon={Shield} aside={<span>{owaspTotal.toLocaleString()} findings</span>}>
          {owaspLoading ? (
            <div className="flex items-center justify-center py-12">
              <LoadingSpinner />
            </div>
          ) : owaspTotal > 0 ? (
            <div className="ov-table-wrap">
              <table className="ov-table">
                <thead>
                  <tr>
                    <th style={{ width: 36 }}>#</th>
                    <th>Category</th>
                    <th className="num">Findings</th>
                    <th className="num" style={{ width: 56 }}>Share</th>
                    <th aria-label="Distribution" style={{ width: 140 }} />
                  </tr>
                </thead>
                <tbody>
                  {owaspRows.map((item, index) => {
                    const name = item.category;
                    const count = item.count;
                    return (
                      <tr key={index}>
                        <td><span className="ov-rank">{index + 1}</span></td>
                        <td className="trunc" title={name}>{name}</td>
                        <td className="num">{count.toLocaleString()}</td>
                        <td className="num" style={{ color: 'var(--muted)' }}>{owaspTotal ? Math.round((count / owaspTotal) * 100) : 0}%</td>
                        <td><Meter value={count} max={owaspMax} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState icon={Shield} text="No findings map to an OWASP Top 10 category." />
          )}
        </Panel>
      )}

      <Panel
        title="False positives"
        icon={Eraser}
        aside={fpData ? <span>{fpData.false_positives.toLocaleString()} of {fpData.total_findings.toLocaleString()} findings</span> : undefined}
      >
        {fpLoading ? (
          <div className="flex items-center justify-center py-12">
            <LoadingSpinner />
          </div>
        ) : fpError || !fpData ? (
          <EmptyState icon={AlertTriangle} text="False-positive analysis could not be loaded." />
        ) : fpData.total_findings === 0 ? (
          <EmptyState icon={Eraser} text="No findings yet, so there is no false-positive rate." href="/scans" action="Start a scan" />
        ) : (
          <div className="ov-grid-2 ov-grid-wide-r" style={{ alignItems: 'start' }}>
            <div style={{ display: 'grid', gap: 10, padding: '4px 0' }}>
              <div className="ov-kpi-value" style={{ color: fpTone }}>
                {fpRate.toFixed(1)}
                <small>%</small>
              </div>
              <Meter value={fpRate} max={100} color={fpTone} />
              <p style={{ fontSize: 12, color: 'var(--muted)', margin: 0 }}>
                {fpRate < 10 ? 'Low noise: most findings are being confirmed.' : fpRate < 30 ? 'Moderate noise: review the noisiest vulnerability types.' : 'High noise: detection rules likely need tuning.'}
              </p>
            </div>
            {fpTypes.length > 0 ? (
              <div className="ov-table-wrap">
                <table className="ov-table">
                  <thead>
                    <tr>
                      <th>Vulnerability type</th>
                      <th className="num">Marked FP</th>
                      <th aria-label="Distribution" style={{ width: 140 }} />
                    </tr>
                  </thead>
                  <tbody>
                    {fpTypes.slice(0, 8).map(([name, count]) => (
                      <tr key={name}>
                        <td className="trunc" title={name}>{name}</td>
                        <td className="num">{count.toLocaleString()}</td>
                        <td><Meter value={count} max={fpTypes[0][1]} color="var(--amber)" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState icon={CheckCircle2} text="No findings have been marked as false positives." />
            )}
          </div>
        )}
      </Panel>
    </div>
  );
}
