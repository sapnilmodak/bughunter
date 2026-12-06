'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileText, Layers, Search, ShieldCheck } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  digitalTwinReportsApi,
  downloadBlob,
  DT_REPORT_FORMATS,
  DT_REPORT_KINDS,
  DtReportFormat,
  DtReportKind,
  DtTwin,
} from '@/lib/api/digital-twin';
import {
  Card,
  Callout,
  CodeBlock,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const KIND_LABELS: Record<DtReportKind, string> = {
  enterprise_posture: 'Enterprise posture',
  exposure_assessment: 'Exposure assessment',
  blast_radius: 'Blast radius',
  critical_asset_protection: 'Critical asset protection',
  remediation_impact: 'Remediation impact',
  security_control_coverage: 'Security control coverage',
  historical_comparison: 'Historical comparison',
  predictive_risk: 'Predictive risk',
};
/** Kinds whose data gathering needs extra params (siorf/digital_twin/reporting.py `build()`). */
const KIND_NEEDS_ASSESSMENT = new Set<DtReportKind>(['blast_radius']);
const KIND_NEEDS_SNAPSHOTS = new Set<DtReportKind>(['historical_comparison']);

export default function DigitalTwinReportsPage() {
  const qc = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [kind, setKind] = useState<DtReportKind>('enterprise_posture');
  const [title, setTitle] = useState('');
  const [assessmentId, setAssessmentId] = useState('');
  const [snapA, setSnapA] = useState('');
  const [snapB, setSnapB] = useState('');
  const [reportId, setReportId] = useState('');
  const [lookupId, setLookupId] = useState('');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem('ic.ws') || '');
      setTwinId(window.sessionStorage.getItem('dt.twin') || '');
    } catch { /* storage unavailable */ }
  }, []);
  const pickWs = (v: string) => { setWs(v); setTwinId(''); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };
  const pickTwin = (v: string) => { setTwinId(v); try { window.sessionStorage.setItem('dt.twin', v); } catch { /* ignore */ } };

  const wsList = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList.data?.workspaces?.length) pickWs(wsList.data.workspaces[0].workspace_id); }, [ws, wsList.data]);

  const twins = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 200 }),
    enabled: Boolean(ws),
  });
  useEffect(() => { if (ws && !twinId && twins.data?.items?.length) pickTwin(twins.data.items[0].twin_id); }, [ws, twinId, twins.data]);

  const snapshots = useQuery({
    queryKey: ['dt', ws, twinId, 'snapshots'],
    queryFn: () => digitalTwinApi.listSnapshots(ws, twinId),
    enabled: Boolean(ws && twinId && KIND_NEEDS_SNAPSHOTS.has(kind)),
  });

  const reports = useQuery({
    queryKey: ['dt', ws, twinId, 'reports'],
    queryFn: () => digitalTwinReportsApi.listReports(ws, twinId),
    enabled: Boolean(ws && twinId),
  });

  const createReport = useMutation({
    mutationFn: () => {
      const params =
        KIND_NEEDS_ASSESSMENT.has(kind) ? { assessment_id: assessmentId } :
        KIND_NEEDS_SNAPSHOTS.has(kind) ? { snapshot_a: snapA, snapshot_b: snapB } :
        undefined;
      return digitalTwinReportsApi.createReport(ws, { twin_id: twinId, kind, title, params });
    },
    onSuccess: (r) => {
      setReportId(r.report_id);
      setTitle('');
      qc.invalidateQueries({ queryKey: ['dt', ws, twinId, 'reports'] });
    },
  });

  const report = useQuery({
    queryKey: ['dt', ws, 'report', reportId],
    queryFn: () => digitalTwinReportsApi.getReport(ws, reportId),
    enabled: Boolean(ws && reportId),
  });

  const [exporting, setExporting] = useState<DtReportFormat | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const runExport = async (format: DtReportFormat) => {
    if (!reportId) return;
    setExporting(format);
    setExportError(null);
    try {
      const blob = await digitalTwinReportsApi.exportReportBlob(ws, reportId, format);
      downloadBlob(blob, `digital-twin-report-${reportId}.${format}`, format === 'json' ? 'application/json' : format === 'csv' ? 'text/csv' : 'application/pdf');
    } catch (e) {
      setExportError(errMsg(e, 'Export failed'));
    } finally {
      setExporting(null);
    }
  };

  const needsAssessment = KIND_NEEDS_ASSESSMENT.has(kind);
  const needsSnapshots = KIND_NEEDS_SNAPSHOTS.has(kind);
  const canCreate = Boolean(ws && twinId && title.trim() && (!needsAssessment || assessmentId.trim()) && (!needsSnapshots || (snapA && snapB)));

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'Reports']}
        title="Digital Twin Reports"
        icon={FileText}
        subtitle="Builds one of the 8 real report kinds TwinReportingService implements, hashes the body at generation time so it can never silently change afterward, and exports to JSON, CSV or PDF using the platform's existing formula-safe renderers."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => pickWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList.data?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Report flow"
        steps={[
          { label: 'Pick a kind', hint: 'One of the 8 real kinds this service implements' },
          { label: 'Build', hint: 'Data is gathered and hashed at generation time' },
          { label: 'Export', hint: 'JSON, CSV or PDF - a real file download' },
        ]}
      />

      {!ws && <section className="tz-card"><EmptyBlock icon={FileText} title="No workspace selected" text="Pick a workspace above." /></section>}

      {ws && (
        <Card title="Digital twin" icon={Layers}>
          {twins.isLoading ? (
            <PanelSkeleton rows={2} title={false} />
          ) : !twins.data?.items?.length ? (
            <EmptyBlock icon={Layers} title="No digital twins in this workspace" text="Create one under Digital Twin > Models first." />
          ) : (
            <label className="flex items-center gap-2 text-sm">Twin
              <select aria-label="Digital twin" value={twinId} onChange={(e) => pickTwin(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                {twins.data.items.map((t: DtTwin) => <option key={t.twin_id} value={t.twin_id}>{t.name} ({t.twin_type})</option>)}
              </select>
            </label>
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Build a report" icon={ShieldCheck}>
          <div className="flex flex-wrap gap-3">
            <label className="flex flex-col gap-1 text-xs text-text-secondary">Kind
              <select className="tz-input" value={kind} onChange={(e) => setKind(e.target.value as DtReportKind)}>
                {DT_REPORT_KINDS.map((k) => <option key={k} value={k}>{KIND_LABELS[k]}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-text-secondary" style={{ minWidth: 260 }}>Title
              <input className="tz-input" value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Report title" />
            </label>
            {needsAssessment && (
              <label className="flex flex-col gap-1 text-xs text-text-secondary" style={{ minWidth: 260 }}>Blast-radius assessment_id
                <input className="tz-input" value={assessmentId} onChange={(e) => setAssessmentId(e.target.value)} placeholder="assessment_id from Blast Radius Explorer" />
              </label>
            )}
            {needsSnapshots && (
              <>
                <label className="flex flex-col gap-1 text-xs text-text-secondary">Snapshot A
                  <select className="tz-input" value={snapA} onChange={(e) => setSnapA(e.target.value)}>
                    <option value="">Select...</option>
                    {(snapshots.data ?? []).map((s) => <option key={s.dt_snapshot_id} value={s.dt_snapshot_id}>{s.label || s.dt_snapshot_id.slice(0, 8)}</option>)}
                  </select>
                </label>
                <label className="flex flex-col gap-1 text-xs text-text-secondary">Snapshot B
                  <select className="tz-input" value={snapB} onChange={(e) => setSnapB(e.target.value)}>
                    <option value="">Select...</option>
                    {(snapshots.data ?? []).map((s) => <option key={s.dt_snapshot_id} value={s.dt_snapshot_id}>{s.label || s.dt_snapshot_id.slice(0, 8)}</option>)}
                  </select>
                </label>
              </>
            )}
          </div>
          <div style={{ marginTop: 10 }}>
            <button type="button" className="tz-btn" disabled={!canCreate || createReport.isPending} onClick={() => createReport.mutate()}>
              {createReport.isPending ? 'Building...' : 'Build report'}
            </button>
            {createReport.isError && <ErrorBlock title="Could not build report" message={errMsg(createReport.error, 'Unknown error')} />}
          </div>
        </Card>
      )}

      {ws && twinId && (
        <Card title="Reports" icon={FileText} sub={`${reports.data?.total ?? 0} report(s) for this twin`}>
          {reports.isLoading && <PanelSkeleton rows={4} />}
          {reports.isError && <ErrorBlock title="Could not load reports" message={errMsg(reports.error, 'Unknown error')} onRetry={() => reports.refetch()} />}
          {reports.data && (
            !reports.data.items.length ? (
              <EmptyBlock icon={FileText} title="No reports yet" text="Build one above." />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead>
                    <tr><th>Title</th><th>Kind</th><th>Created</th><th></th></tr>
                  </thead>
                  <tbody>
                    {reports.data.items.map((r) => (
                      <tr key={r.report_id} className="tz-row" tabIndex={0} onClick={() => setReportId(r.report_id)} onKeyDown={(e) => { if (e.key === 'Enter') setReportId(r.report_id); }}>
                        <td>{r.title}</td>
                        <td><Tag>{KIND_LABELS[r.kind as DtReportKind] || r.kind}</Tag></td>
                        <td><RelTime value={r.created_at} seconds /></td>
                        <td><button type="button" className="tz-btn" onClick={(e) => { e.stopPropagation(); setReportId(r.report_id); }}>Open</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          )}
        </Card>
      )}

      <Card title="Open an existing report" icon={Search} sub="Look up by report_id">
        <div className="flex items-center gap-2">
          <input className="tz-input" placeholder="report_id" value={lookupId} onChange={(e) => setLookupId(e.target.value)} style={{ maxWidth: 320 }} />
          <button type="button" className="tz-btn" disabled={!lookupId} onClick={() => setReportId(lookupId)}>Open</button>
        </div>
      </Card>

      {reportId && (
        <Card title={report.data?.title || `Report ${reportId}`} icon={FileText}>
          {report.isLoading && <PanelSkeleton rows={6} />}
          {report.isError && <ErrorBlock title="Could not load this report" message={errMsg(report.error, 'Unknown error')} onRetry={() => report.refetch()} />}
          {report.data && (
            <>
              <div className="flex flex-wrap gap-2" style={{ marginBottom: 8 }}>
                <Tag>{KIND_LABELS[report.data.kind as DtReportKind] || report.data.kind}</Tag>
                <Tag tone={report.data.integrity_ok ? 'green' : 'red'}>{report.data.integrity_ok ? 'content hash verified' : 'CONTENT HASH MISMATCH'}</Tag>
                <Tag title={report.data.data_sha256}>sha256 {report.data.data_sha256.slice(0, 10)}</Tag>
              </div>
              {!report.data.integrity_ok && <Callout tone="red">This report's stored data does not match its recorded hash - treat its contents as untrustworthy.</Callout>}
              <div className="flex flex-wrap gap-2" style={{ marginBottom: 10 }}>
                {DT_REPORT_FORMATS.map((fmt) => (
                  <button key={fmt} type="button" className="tz-btn" disabled={exporting !== null} onClick={() => runExport(fmt)}>
                    <Download /> {exporting === fmt ? 'Downloading...' : `Download ${fmt.toUpperCase()}`}
                  </button>
                ))}
              </div>
              {exportError && <ErrorBlock title="Export failed" message={exportError} />}
              <CodeBlock title="Report data" code={JSON.stringify(report.data.data, null, 2)} maxHeight={420} />
            </>
          )}
        </Card>
      )}
    </div>
  );
}
