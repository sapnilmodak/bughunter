'use client';

/** Analytics tabs: charts, scan comparison, posture, surface, risk, performance, trends and export. */
import './analytics.css';
import Link from 'next/link';
import { useState, type ReactNode } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Bug,
  CheckCircle2,
  Clock,
  Download,
  GitCompare,
  Network,
  PieChart,
  Shield,
  Target,
  TrendingUp,
} from 'lucide-react';
import { Panel, Segmented } from '@/components/console';
import { EmptyState, KpiCard, Meter, SevChip, TrendChart, relTime, shortDate } from '@/components/overview';
import { analyticsApi, type AnalyticsPeriod, type ScanComparison } from '@/lib/api/analytics';
import type { TrendMetric } from '@/lib/api/charts';
import { scansApi } from '@/lib/api/scans';
import { useUIStore } from '@/lib/store/uiStore';
import { renderText } from '@/lib/utils/formatters';
import {
  CustomChart,
  DataTable,
  HeatmapChart,
  NetworkChart,
  Note,
  QueryState,
  RankedBars,
  SankeyChart,
  SeverityPieChart,
  TimelineChart,
  TrendLineChart,
} from './ChartViews';
import { errorText, formatDuration, label, rank, unclassified } from './logic';

/* ---------- shared controls ---------- */

function Select<T extends string>({ title, value, onChange, options }: { title: string; value: T; onChange: (v: T) => void; options: Array<[T, string]> }) {
  return (
    <label className="an2-control">
      {title}
      <select value={value} onChange={(e) => onChange(e.target.value as T)}>
        {options.map(([id, text]) => <option key={id} value={id}>{text}</option>)}
      </select>
    </label>
  );
}

function useScanOptions() {
  return useQuery({ queryKey: ['analytics-scan-options'], queryFn: () => scansApi.list({ limit: 100, offset: 0 }) });
}

function ScanSelect({ title, value, onChange, allLabel }: { title: string; value: string; onChange: (v: string) => void; allLabel: string }) {
  const scans = useScanOptions();
  return (
    <label className="an2-control">
      {title}
      <select value={value} onChange={(e) => onChange(e.target.value)} disabled={scans.isLoading}>
        <option value="">{scans.isLoading ? 'Loading scans...' : allLabel}</option>
        {(scans.data?.items || []).map((s) => (
          <option key={s.id} value={s.id}>
            {renderText(s.target, 'Unknown target')} - {s.status} - {s.id.slice(0, 8)}
          </option>
        ))}
      </select>
      {scans.isError && <span role="alert" style={{ color: 'var(--red)' }}>Scan list failed: {errorText(scans.error)}</span>}
      {scans.data && scans.data.total > scans.data.items.length && <span>Newest {scans.data.items.length} of {scans.data.total} scans listed.</span>}
    </label>
  );
}

const PERIODS: Array<{ id: AnalyticsPeriod; label: string }> = (['7d', '30d', '90d', '1y'] as const).map((p) => ({ id: p, label: p }));

/* ---------- charts ---------- */

const FINDING_FIELDS: Array<[string, string]> = [
  ['vulnerability', 'Vulnerability'],
  ['severity', 'Severity'],
  ['endpoint', 'Endpoint'],
  ['parameter', 'Parameter'],
  ['method', 'HTTP method'],
];

export function ChartsView() {
  const [period, setPeriod] = useState<AnalyticsPeriod>('30d');
  const [pieScan, setPieScan] = useState('');
  const [metric, setMetric] = useState<TrendMetric>('vulnerabilities');
  const [heatX, setHeatX] = useState('vulnerability');
  const [heatY, setHeatY] = useState('severity');
  const [from, setFrom] = useState('vulnerability');
  const [to, setTo] = useState('endpoint');
  const [entity, setEntity] = useState<'findings' | 'scans'>('findings');
  const [custom, setCustom] = useState<'bar' | 'line'>('bar');

  return (
    <div className="console-stack">
      <Panel title="Vulnerability timeline" icon={BarChart3} aside={<Segmented size="sm" value={period} onChange={setPeriod} options={PERIODS} />}>
        <TimelineChart period={period} />
      </Panel>
      <div className="ov-grid-2">
        <Panel title="Severity pie" icon={PieChart}>
          <div className="an2-controls">
            <ScanSelect title="Scope" value={pieScan} onChange={setPieScan} allLabel="All scans (server samples 100)" />
          </div>
          <SeverityPieChart scanId={pieScan || undefined} />
        </Panel>
        <Panel title="Trend line" icon={TrendingUp} aside={<span>Last {period}</span>}>
          <div className="an2-controls">
            <Select title="Metric" value={metric} onChange={setMetric} options={[['vulnerabilities', 'Vulnerabilities'], ['scans', 'Scans'], ['findings', 'Findings']]} />
          </div>
          <TrendLineChart metric={metric} period={period} />
        </Panel>
      </div>
      <Panel title="Heatmap" icon={BarChart3}>
        <div className="an2-controls" style={{ marginBottom: 12 }}>
          <Select title="Columns" value={heatX} onChange={setHeatX} options={FINDING_FIELDS} />
          <Select title="Rows" value={heatY} onChange={setHeatY} options={FINDING_FIELDS} />
        </div>
        <HeatmapChart x={heatX} y={heatY} />
      </Panel>
      <Panel title="Sankey flow" icon={Network}>
        <div className="an2-controls" style={{ marginBottom: 12 }}>
          <Select title="From" value={from} onChange={setFrom} options={FINDING_FIELDS} />
          <Select title="To" value={to} onChange={setTo} options={FINDING_FIELDS} />
        </div>
        <SankeyChart source={from} target={to} />
      </Panel>
      <Panel title="Network graph" icon={Network} aside={<Segmented size="sm" value={entity} onChange={setEntity} options={[{ id: 'findings', label: 'Findings' }, { id: 'scans', label: 'Scans' }]} />}>
        <NetworkChart entity={entity} />
      </Panel>
      <Panel title="Custom chart" icon={BarChart3} aside={<Segmented size="sm" value={custom} onChange={setCustom} options={[{ id: 'bar', label: 'Scans by state' }, { id: 'line', label: 'Findings per scan' }]} />}>
        <CustomChart type={custom} />
        <Note>These are the only two series the custom-chart API produces; it does not apply query filters.</Note>
      </Panel>
    </div>
  );
}

/* ---------- compare ---------- */

type Finding = Record<string, unknown>;

function FindingRows({ title, rows, scanId, extra }: { title: string; rows: Finding[]; scanId: string; extra?: (index: number) => ReactNode }) {
  return (
    <Panel title={title} aside={<span>{rows.length.toLocaleString()}</span>}>
      {rows.length === 0 ? (
        <EmptyState icon={CheckCircle2} text="Nothing in this group." />
      ) : (
        <div className="ov-table-wrap">
          <table className="ov-table">
            <thead>
              <tr><th>Severity</th><th>Vulnerability</th><th>Endpoint</th><th>Parameter</th>{extra && <th>Change</th>}</tr>
            </thead>
            <tbody>
              {rows.slice(0, 200).map((f, i) => (
                <tr key={i}>
                  <td><SevChip severity={label(f.severity, 'unknown')} /></td>
                  <td className="an2-wrap">{label(f.vulnerability ?? f.type)}</td>
                  <td className="an2-wrap"><span className="ov-mono">{label(f.endpoint, '-')}</span></td>
                  <td className="an2-wrap">{label(f.parameter, '-')}</td>
                  {extra && <td>{extra(i)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > 200 && <Note>Showing 200 of {rows.length.toLocaleString()}.</Note>}
      <Note><Link href={`/scans/${encodeURIComponent(scanId)}`} className="ov-link">Open scan {scanId.slice(0, 8)}</Link></Note>
    </Panel>
  );
}

function CompareResult({ result }: { result: ScanComparison }) {
  const { scan1, scan2, comparison: c } = result;
  return (
    <>
      <div className="ov-kpis">
        <KpiCard label="New in comparison scan" value={c.new_count.toLocaleString()} icon={AlertTriangle} tone="var(--red)" foot={`${scan2.findings_count} findings, ${relTime(scan2.created_at)}`} />
        <KpiCard label="No longer reported" value={c.fixed_count.toLocaleString()} icon={CheckCircle2} tone="var(--green)" foot={`${scan1.findings_count} findings in baseline, ${relTime(scan1.created_at)}`} />
        <KpiCard label="Changed" value={c.changed_count.toLocaleString()} icon={GitCompare} tone="var(--amber)" foot="Severity or confidence differs" />
      </div>
      <Note>
        Findings are matched on endpoint, parameter and vulnerability type. &quot;No longer reported&quot; means absent from the comparison scan, not verified as fixed.
        {label(scan1.target) !== label(scan2.target) ? ' These two scans have different targets.' : ''}
      </Note>
      <FindingRows title="New findings" rows={c.new_findings} scanId={scan2.scan_id} />
      <FindingRows title="No longer reported" rows={c.fixed_findings} scanId={scan1.scan_id} />
      <FindingRows
        title="Changed findings"
        rows={c.changed_findings.map((x) => x.finding)}
        scanId={scan2.scan_id}
        extra={(i) => {
          const x = c.changed_findings[i];
          return (
            <span>
              {label(x.previous.severity, '-')} ({label(x.previous.confidence, '-')}) to {label(x.current.severity, '-')} ({label(x.current.confidence, '-')})
            </span>
          );
        }}
      />
    </>
  );
}

export function CompareView() {
  const [baseline, setBaseline] = useState('');
  const [current, setCurrent] = useState('');
  const mutation = useMutation({ mutationFn: (v: { a: string; b: string }) => analyticsApi.compare(v.a, v.b) });
  const ready = baseline && current && baseline !== current;
  const choose = (set: (v: string) => void) => (v: string) => {
    set(v);
    mutation.reset();
  };
  return (
    <div className="console-stack">
      <Panel title="Compare two scans" icon={GitCompare}>
        <div className="an2-controls">
          <ScanSelect title="Baseline scan" value={baseline} onChange={choose(setBaseline)} allLabel="Select a scan" />
          <ScanSelect title="Comparison scan" value={current} onChange={choose(setCurrent)} allLabel="Select a scan" />
          <button type="button" className="an2-btn an2-btn-primary" disabled={!ready || mutation.isPending} onClick={() => mutation.mutate({ a: baseline, b: current })}>
            {mutation.isPending ? 'Comparing...' : 'Compare'}
          </button>
        </div>
        {baseline && baseline === current && <Note>Pick two different scans.</Note>}
        {mutation.isError && <p className="an2-note" role="alert" style={{ color: 'var(--red)' }}>{errorText(mutation.error)}</p>}
      </Panel>
      {mutation.data ? <CompareResult result={mutation.data} /> : null}
    </div>
  );
}

/* ---------- posture: compliance + remediation ---------- */

const STATUS_TEXT: Record<string, string> = {
  compliant: 'Compliant (no open critical or high findings)',
  'needs-improvement': 'Needs improvement (open critical or high findings, score 50 or more)',
  'non-compliant': 'Non-compliant (score below 50)',
};

export function PostureView() {
  const compliance = useQuery({ queryKey: ['analytics-compliance'], queryFn: () => analyticsApi.getCompliance() });
  const remediation = useQuery({ queryKey: ['analytics-remediation'], queryFn: () => analyticsApi.getRemediation() });
  return (
    <div className="console-stack">
      <Panel title="Compliance score" icon={Shield}>
        <QueryState query={compliance}>
          {(d) =>
            d.status === 'not_assessed' ? (
              <EmptyState icon={Shield} text="Not assessed: no scan has completed yet, so there is no compliance rating." href="/scans" action="Run a scan" />
            ) : d.total_findings === 0 ? (
              <EmptyState icon={Shield} text="There are no open findings to score, so no compliance rating is shown." href="/scans" action="Run a scan" />
            ) : (
              <>
                <div className="an2-stat">{d.compliance_score}<small style={{ fontSize: 14, color: 'var(--muted)' }}> / 100</small></div>
                <p>{STATUS_TEXT[d.status] || d.status}</p>
                <Meter value={d.compliance_score} max={100} color={d.compliance_score >= 80 ? 'var(--green)' : d.compliance_score < 50 ? 'var(--red)' : 'var(--amber)'} />
                <Note>
                  Formula: 100 minus 10 per critical finding ({d.critical_findings}) and 5 per high finding ({d.high_findings}), across {d.total_findings.toLocaleString()} unresolved findings (fixed and false-positive findings are excluded).
                  This is a severity heuristic, not an assessment against any compliance framework. Framework reports are under{' '}
                  <Link href="/reports/compliance" className="ov-link">compliance reports</Link>.
                </Note>
              </>
            )
          }
        </QueryState>
      </Panel>
      <Panel title="Remediation tracking" icon={CheckCircle2}>
        <QueryState query={remediation}>
          {(d) =>
            d.total_findings === 0 ? (
              <EmptyState icon={CheckCircle2} text="No findings to track yet." />
            ) : (
              <>
                <div className="an2-stat">{d.remediation_rate.toFixed(1)}<small style={{ fontSize: 14, color: 'var(--muted)' }}>% fixed</small></div>
                <RankedBars rows={rank({ ...d.status_breakdown, ...(unclassified(d.total_findings, d.status_breakdown) ? { 'other status': unclassified(d.total_findings, d.status_breakdown) } : {}) })} />
                <Note>{d.total_findings.toLocaleString()} findings. A finding with no recorded status is counted as open. Update statuses on the <Link href="/remediation" className="ov-link">remediation page</Link>.</Note>
              </>
            )
          }
        </QueryState>
      </Panel>
    </div>
  );
}

/* ---------- surface: attack surface + coverage ---------- */

function Tags({ items, total }: { items: string[]; total: number }) {
  if (!items.length) return <Note>None recorded.</Note>;
  return (
    <>
      <div className="an2-tags">{items.map((v, i) => <span className="an2-tag" key={i}>{label(v)}</span>)}</div>
      {total > items.length && <Note>Showing {items.length} of {total.toLocaleString()} (the server returns at most 100).</Note>}
    </>
  );
}

export function SurfaceView() {
  const [scan, setScan] = useState('');
  const surface = useQuery({ queryKey: ['analytics-attack-surface', scan], queryFn: () => analyticsApi.getAttackSurface(scan || undefined) });
  const coverage = useQuery({ queryKey: ['analytics-coverage', scan], queryFn: () => analyticsApi.getCoverage(scan || undefined) });
  return (
    <div className="console-stack">
      <div className="an2-controls"><ScanSelect title="Scope" value={scan} onChange={setScan} allLabel="All scans" /></div>
      <Panel title="Attack surface" icon={Target}>
        <QueryState query={surface}>
          {(d) =>
            d.unique_endpoints + d.unique_parameters + d.unique_vulnerability_types === 0 ? (
              <EmptyState icon={Target} text="No findings in this scope, so no surface can be derived from them." />
            ) : (
              <div className="console-stack">
                <div className="ov-kpis">
                  <KpiCard label="Endpoints with findings" value={d.unique_endpoints.toLocaleString()} icon={Target} />
                  <KpiCard label="Parameters with findings" value={d.unique_parameters.toLocaleString()} icon={Activity} />
                  <KpiCard label="Vulnerability types" value={d.unique_vulnerability_types.toLocaleString()} icon={Bug} />
                </div>
                <div><h3>Endpoints</h3><Tags items={d.endpoints} total={d.unique_endpoints} /></div>
                <div><h3>Parameters</h3><Tags items={d.parameters} total={d.unique_parameters} /></div>
                <div><h3>Vulnerability types</h3><Tags items={d.vulnerability_types} total={d.unique_vulnerability_types} /></div>
                <Note>Derived from findings only. Assets that produced no finding are not counted.</Note>
              </div>
            )
          }
        </QueryState>
      </Panel>
      <Panel title="Test coverage" icon={CheckCircle2}>
        <QueryState query={coverage}>
          {(d) => (
            <div className="console-stack">
              <div className="ov-kpis">
                <KpiCard label="Endpoints with findings" value={d.endpoints_with_findings.toLocaleString()} icon={Target} />
                <KpiCard
                  label="Coverage"
                  value={typeof d.coverage_percentage === 'number' ? `${d.coverage_percentage.toFixed(1)}%` : 'Unavailable'}
                  icon={CheckCircle2}
                  foot={typeof d.coverage_percentage === 'number' ? `${d.tested_endpoints} of ${d.total_endpoints} recorded endpoints tested` : 'No scan in scope recorded an endpoint inventory'}
                />
              </div>
              {Object.keys(d.test_types).length ? <RankedBars rows={rank(d.test_types)} /> : <Note>No findings in this scope.</Note>}
              <Note>Bars count findings per vulnerability type. Tests that found nothing are not recorded by this API.</Note>
            </div>
          )}
        </QueryState>
      </Panel>
    </div>
  );
}

/* ---------- risk: exploitability + CVSS + CWE ---------- */

export function RiskView() {
  const [scan, setScan] = useState('');
  const exploit = useQuery({ queryKey: ['analytics-exploitability', scan], queryFn: () => analyticsApi.getExploitability(scan || undefined) });
  const cvss = useQuery({ queryKey: ['analytics-cvss', scan], queryFn: () => analyticsApi.getCVSS(scan || undefined) });
  const cwe = useQuery({ queryKey: ['analytics-cwe'], queryFn: () => analyticsApi.getCWE() });
  return (
    <div className="console-stack">
      <div className="an2-controls"><ScanSelect title="Scope (exploitability and CVSS)" value={scan} onChange={setScan} allLabel="All scans" /></div>
      <Panel title="Exploitability" icon={Bug}>
        <QueryState query={exploit}>
          {(d) =>
            d.total_findings === 0 ? (
              <EmptyState icon={Bug} text="No findings in this scope." />
            ) : (
              <>
                <div className="ov-kpis">
                  <KpiCard label="Average" value={d.average_exploitability.toFixed(1)} unit="/10" icon={Activity} />
                  <KpiCard label="Highest" value={d.max_exploitability.toFixed(1)} unit="/10" icon={AlertTriangle} tone="var(--amber)" />
                  <KpiCard label="Scoring 7 or more" value={d.highly_exploitable.toLocaleString()} icon={Bug} tone="var(--red)" foot={`of ${d.total_findings.toLocaleString()} findings`} />
                </div>
                <Note>Estimate: a severity weight (critical 10, high 7, medium 4, low 2, info 0) multiplied by finding confidence (0.5 if none). It is not evidence that anything was exploited.</Note>
              </>
            )
          }
        </QueryState>
      </Panel>
      <Panel title="CVSS" icon={Shield}>
        <QueryState query={cvss}>
          {(d) => {
            const scored = d.critical_count + d.high_count + d.medium_count + d.low_count;
            if (!scored) return <EmptyState icon={Shield} text="No finding in this scope carries a CVSS score." />;
            return (
              <>
                <div className="ov-kpis">
                  <KpiCard label="Average CVSS" value={d.average_cvss.toFixed(1)} icon={Activity} />
                  <KpiCard label="Highest" value={d.max_cvss.toFixed(1)} icon={AlertTriangle} tone="var(--red)" />
                  <KpiCard label="Lowest" value={d.min_cvss.toFixed(1)} icon={CheckCircle2} tone="var(--green)" />
                </div>
                <RankedBars rows={[
                  { label: 'Critical (9.0 to 10)', value: d.critical_count },
                  { label: 'High (7.0 to 8.9)', value: d.high_count },
                  { label: 'Medium (4.0 to 6.9)', value: d.medium_count },
                  { label: 'Low (below 4.0)', value: d.low_count },
                ]} />
                <Note>{scored.toLocaleString()} findings have a score. Unscored findings are excluded.</Note>
              </>
            );
          }}
        </QueryState>
      </Panel>
      <Panel title="CWE classification" icon={Bug} subtitle="All scans">
        <QueryState query={cwe}>
          {(d) =>
            d.total_cwe_types === 0 ? (
              <EmptyState icon={Bug} text={d.total_findings ? `None of the ${d.total_findings.toLocaleString()} findings carries a CWE id.` : 'No findings yet.'} />
            ) : (
              <>
                <RankedBars rows={rank(d.cwe_classification)} limit={15} mono />
                <Note>
                  {Object.values(d.cwe_classification).reduce((a, b) => a + b, 0).toLocaleString()} of {d.total_findings.toLocaleString()} findings carry a CWE id ({d.total_cwe_types} distinct).
                </Note>
                <DataTable head={['CWE', 'Findings']} rows={rank(d.cwe_classification).map((r) => [r.label, r.value])} />
              </>
            )
          }
        </QueryState>
      </Panel>
    </div>
  );
}

/* ---------- performance ---------- */

export function PerformanceView() {
  const query = useQuery({ queryKey: ['analytics-performance'], queryFn: () => analyticsApi.getPerformance() });
  return (
    <Panel title="Scan performance" icon={Clock}>
      <QueryState query={query}>
        {(d) => {
          if (!d.total_scans) return <EmptyState icon={Clock} text="No scans yet." href="/scans" action="Start a scan" />;
          // The server reports 0 when no scan recorded a duration.
          const timed = d.max_duration > 0;
          const show = (v: number) => (timed ? formatDuration(v) : 'Unavailable');
          return (
            <>
              <div className="ov-kpis">
                <KpiCard label="Total scans" value={d.total_scans.toLocaleString()} icon={Target} />
                <KpiCard label="Scans per day" value={d.scans_per_day.toFixed(2)} icon={Activity} foot={`${d.scans_in_window} in the last ${d.scans_per_day_window_days} days`} />
                <KpiCard label="Completed" value={d.completed_scans.toLocaleString()} icon={CheckCircle2} tone="var(--green)" />
                <KpiCard label="Failed" value={d.failed_scans.toLocaleString()} icon={AlertTriangle} tone="var(--red)" />
                <KpiCard label="Average duration" value={show(d.average_duration)} icon={Clock} />
                <KpiCard label="Shortest" value={show(d.min_duration)} icon={Clock} />
                <KpiCard label="Longest" value={show(d.max_duration)} icon={Clock} />
              </div>
              <Note>
                {timed ? 'Durations cover only scans that recorded one.' : 'No scan has a recorded duration.'}
              </Note>
            </>
          );
        }}
      </QueryState>
    </Panel>
  );
}

/* ---------- trends + export ---------- */

export function TrendsView() {
  const [period, setPeriod] = useState<AnalyticsPeriod>('30d');
  const [format, setFormat] = useState<'csv' | 'json'>('csv');
  const addToast = useUIStore((s) => s.addToast);
  const trends = useQuery({ queryKey: ['analytics-trends', period], queryFn: () => analyticsApi.getTrends(period) });
  const download = useMutation({
    mutationFn: async () => {
      const blob = await analyticsApi.exportData(format, period);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `analytics-${period}.${format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    },
    onSuccess: () => addToast('Export downloaded', 'success'),
    onError: (e) => addToast(`Export failed: ${errorText(e)}`, 'error'),
  });
  return (
    <div className="console-stack">
      <Panel title="Daily trends" icon={TrendingUp} aside={<Segmented size="sm" value={period} onChange={setPeriod} options={PERIODS} />}>
        <QueryState query={trends}>
          {(d) =>
            !d.trends.length ? (
              <EmptyState icon={TrendingUp} text={`No scans in the last ${period}.`} />
            ) : (
              <>
                <div className="ov-kpis">
                  <KpiCard label="Days with scans" value={d.summary.total_days.toLocaleString()} icon={Clock} />
                  <KpiCard label="Scans" value={d.summary.total_scans.toLocaleString()} icon={Target} />
                  <KpiCard label="Findings" value={d.summary.total_findings.toLocaleString()} icon={AlertTriangle} tone="var(--amber)" />
                  <KpiCard label="Findings per scan day" value={d.summary.avg_findings_per_day.toFixed(1)} icon={Activity} />
                </div>
                <TrendChart points={d.trends.map((t) => ({ label: shortDate(t.date), value: t.findings }))} />
                <DataTable
                  head={['Day', 'Scans', 'Findings', 'Critical', 'High', 'Medium', 'Low', 'Info']}
                  rows={d.trends.map((t) => [t.date, t.scans, t.findings, t.critical_severity ?? '-', t.high_severity, t.medium_severity, t.low_severity, t.info_severity ?? '-'])}
                />
              </>
            )
          }
        </QueryState>
      </Panel>
      <Panel title="Export" icon={Download}>
        <div className="an2-controls">
          <Select title="Format" value={format} onChange={setFormat} options={[['csv', 'CSV'], ['json', 'JSON']]} />
          <button type="button" className="an2-btn an2-btn-primary" disabled={download.isPending} onClick={() => download.mutate()}>
            <Download size={14} aria-hidden /> {download.isPending ? 'Preparing...' : `Download ${period} export`}
          </button>
        </div>
        <Note>Exports the daily scan and severity counts above for the selected period. Individual findings are not included.</Note>
      </Panel>
    </div>
  );
}
