'use client';

import { useState } from 'react';
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { CoverageFile, TestChangeGroup, TestFailure, TestReport, platformAuditApi } from '@/lib/api/platform-audit';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, canRun, Col, Empty, ErrorBox, KV, PagedList, toneFor, usePermissions } from './shared';

const FAILURES_PER_PAGE = 20;

const when = (epoch: number) => new Date(epoch * 1000).toLocaleString();
const pct = (v: number | null | undefined) => (v == null ? 'unknown' : `${v}%`);

/** Shared query: the report list of a run, newest first. */
export function useTestReports(runId: string | null | undefined) {
  return useQuery({ queryKey: ['pa', 'test-reports', runId], queryFn: () => platformAuditApi.testReports(runId!), enabled: !!runId });
}

function UploadForm({ runId, onUploaded }: { runId: string; onUploaded: (r: TestReport) => void }) {
  const { has, loading } = usePermissions();
  const toast = useUIStore((s) => s.addToast);
  const qc = useQueryClient();
  const [junit, setJunit] = useState<File[]>([]);
  const [coverage, setCoverage] = useState<File[]>([]);
  const [commitId, setCommitId] = useState('');
  const [formKey, setFormKey] = useState(0);
  const commit = commitId.trim();
  const problem = !junit.length ? 'Choose at least one JUnit XML file.'
    : junit.length > 5 ? 'At most 5 JUnit files.'
      : coverage.length > 3 ? 'At most 3 coverage files.'
        : commit && !/^[0-9a-fA-F]{7,64}$/.test(commit) ? 'The commit id must be 7 to 64 hexadecimal characters.' : null;
  const upload = useMutation({
    mutationFn: () => platformAuditApi.uploadTestReport(runId, { junit, coverage, commitId: commit || undefined }),
    onSuccess: (report) => {
      setJunit([]); setCoverage([]); setCommitId(''); setFormKey((k) => k + 1);
      qc.invalidateQueries({ queryKey: ['pa', 'test-reports', runId] });
      toast('Test report uploaded', 'success');
      onUploaded(report);
    },
  });
  if (loading) return <LoadingSpinner size="sm" />;
  if (!has(canRun)) return <Empty>Uploading test reports needs the {canRun} permission.</Empty>;
  const input = 'mt-1 block w-full text-xs file:mr-2 file:rounded file:border file:border-veil/20 file:bg-transparent file:px-2 file:py-1 file:text-text-primary';
  return (
    <form key={formKey} onSubmit={(e) => { e.preventDefault(); if (!problem) upload.mutate(); }} className="space-y-3">
      <div className="grid gap-3 md:grid-cols-3">
        <label className="text-xs text-text-secondary">JUnit XML (required, up to 5 files, 10 MB each)
          <input type="file" multiple accept=".xml,text/xml,application/xml" className={input} onChange={(e) => setJunit(Array.from(e.target.files ?? []))} />
        </label>
        <label className="text-xs text-text-secondary">Coverage (optional: Cobertura XML, lcov or coverage.py JSON, up to 3 files, 20 MB each)
          <input type="file" multiple accept=".xml,.info,.lcov,.json" className={input} onChange={(e) => setCoverage(Array.from(e.target.files ?? []))} />
        </label>
        <label className="text-xs text-text-secondary">Commit id the tests ran on (optional)
          <input value={commitId} onChange={(e) => setCommitId(e.target.value)} placeholder="git rev-parse HEAD" className="mt-1 block w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="submit" disabled={!!problem || upload.isPending} className="rounded border border-accent/40 px-4 py-2 text-sm text-accent disabled:opacity-50">
          {upload.isPending ? 'Uploading and parsing…' : 'Upload test report'}
        </button>
        {problem && <span className="text-xs text-text-secondary">{problem}</span>}
      </div>
      {upload.error && <p role="alert" className="text-sm text-red-300">Upload rejected: {(upload.error as Error).message || 'unknown error'}</p>}
      <p className="text-xs text-text-secondary">The files are only parsed; the platform does not run tests or code. XML containing a DOCTYPE is rejected.</p>
    </form>
  );
}

function Failures({ items, total }: { items: TestFailure[]; total: number }) {
  const [page, setPage] = useState(0);
  if (!total) return <Empty>This report lists no failed or errored tests.</Empty>;
  const shown = items.slice(page * FAILURES_PER_PAGE, (page + 1) * FAILURES_PER_PAGE);
  return (
    <>
      <ul className="space-y-2">
        {shown.map((f, i) => (
          <li key={`${page}-${i}`} className="rounded border border-veil/10 p-2 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={toneFor('FAILED')}>{f.status}</Badge>
              <span className="break-all text-text-primary">{f.name || '(unnamed test)'}</span>
            </div>
            <code className="break-all text-xs text-text-secondary">{f.file || f.classname || f.suite || 'file not reported'}</code>
            {f.message ? (
              <details className="mt-1 text-xs">
                <summary className="cursor-pointer text-text-secondary">Message{f.message_truncated ? ' (truncated)' : ''}</summary>
                <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-veil/5 p-2 text-[11px]">{f.message}</pre>
              </details>
            ) : <p className="text-xs text-text-secondary">No message in the report.</p>}
          </li>
        ))}
      </ul>
      {items.length > FAILURES_PER_PAGE && (
        <div className="mt-2 flex items-center justify-between text-xs text-text-secondary">
          <span>{page * FAILURES_PER_PAGE + 1}-{Math.min((page + 1) * FAILURES_PER_PAGE, items.length)} of {items.length}{total > items.length ? ` listed (${total} in total)` : ''}</span>
          <span className="space-x-3">
            <button type="button" disabled={page === 0} onClick={() => setPage(page - 1)} className="disabled:opacity-40">Prev</button>
            <button type="button" disabled={(page + 1) * FAILURES_PER_PAGE >= items.length} onClick={() => setPage(page + 1)} className="disabled:opacity-40">Next</button>
          </span>
        </div>
      )}
    </>
  );
}

function Changes({ label, group }: { label: string; group: TestChangeGroup }) {
  return (
    <details className="rounded border border-veil/10 p-2 text-sm">
      <summary className="cursor-pointer">{label}: <b>{group.count}</b></summary>
      {group.tests.length ? (
        <ul className="mt-1 max-h-48 space-y-1 overflow-auto text-xs">
          {group.tests.map((t, i) => <li key={i} className="break-all">{t.name} <span className="text-text-secondary">{t.file || t.classname}</span></li>)}
        </ul>
      ) : group.count > 0 ? <p className="mt-1 text-xs text-text-secondary">Names are not available (beyond the stored failure list).</p> : null}
      {group.tests.length > 0 && group.tests.length < group.count && <p className="mt-1 text-xs text-text-secondary">{group.count - group.tests.length} more not listed.</p>}
    </details>
  );
}

function CoverageSection({ report }: { report: TestReport }) {
  const cov = report.coverage;
  if (!cov) return <Empty>No coverage report was uploaded with this test report, so coverage is unknown.</Empty>;
  const routers = report.routers ?? [];
  const withData = routers.filter((r) => r.state === 'has_data').length;
  const ordered = [...routers].sort((a, b) => Number(a.state === 'has_data') - Number(b.state === 'has_data') || a.router_file.localeCompare(b.router_file));
  const cols: Col<CoverageFile>[] = [
    { header: 'File in report', cell: (f) => <code className="break-all text-xs">{f.path}</code>, exportValue: (f) => f.path },
    {
      header: 'Inventoried file',
      cell: (f) => f.inventory_path ? <code className="break-all text-xs">{f.inventory_path}</code>
        : <span className="text-xs text-text-secondary">{f.match === 'ambiguous' ? `ambiguous: ${f.candidates.join(', ')}` : 'not in the inventory'}</span>,
      exportValue: (f) => f.inventory_path ?? f.match,
    },
    { header: 'Lines covered', cell: (f) => `${f.covered} / ${f.lines}`, exportValue: (f) => `${f.covered}/${f.lines}` },
    { header: 'Line coverage', cell: (f) => pct(f.percent), exportValue: (f) => f.percent ?? 'unknown' },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <h3 className="mb-1 text-sm font-medium">API routers ({withData} of {routers.length} have coverage data)</h3>
        <p className="mb-2 text-xs text-text-secondary">&quot;No coverage data&quot; means the uploaded report says nothing about that file, for example because it measured only part of the project. It does not mean the router is untested.</p>
        {!routers.length ? <Empty>The audit inventoried no API routers.</Empty> : (
          <div className="max-h-80 overflow-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-text-secondary"><th className="py-1 pr-4 font-medium">Router</th><th className="py-1 pr-4 font-medium">Lines covered</th><th className="py-1 font-medium">Line coverage</th></tr></thead>
              <tbody>
                {ordered.map((r) => (
                  <tr key={r.router_file} className="border-t border-veil/10">
                    <td className="py-1 pr-4"><code className="break-all text-xs">{r.router_file}</code></td>
                    <td className="py-1 pr-4">{r.state === 'has_data' ? `${r.covered} / ${r.lines}` : '-'}</td>
                    <td className="py-1">{r.state === 'has_data' ? pct(r.percent) : <Badge>{r.state === 'ambiguous' ? 'ambiguous path match' : 'no coverage data'}</Badge>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </GlassCard>
      <PagedList<CoverageFile>
        queryKey={['pa', 'test-coverage', report.report_id]}
        fetcher={(p) => platformAuditApi.testReportCoverage(report.report_id, { q: p.q, limit: p.limit, offset: p.offset, match: p.extra?.match || undefined })}
        columns={cols}
        exportName="coverage-files"
        emptyHint="No file in the coverage report matches."
        filters={[{ key: 'match', label: 'Match', options: [{ value: 'unambiguous', label: 'Mapped' }, { value: 'ambiguous', label: 'Ambiguous' }, { value: 'not_in_inventory', label: 'Not in inventory' }] }]}
      />
    </div>
  );
}

function ReportDetail({ reportId }: { reportId: string }) {
  const q = useQuery({ queryKey: ['pa', 'test-report', reportId], queryFn: () => platformAuditApi.testReport(reportId) });
  if (q.isLoading) return <LoadingSpinner />;
  if (q.error || !q.data) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  const r = q.data;
  const t = r.totals;
  const c = r.comparison;
  return (
    <div className="space-y-3">
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Summary of the uploaded report</h3>
        {r.warnings.length > 0 && (
          <ul role="status" className="mb-3 space-y-1 rounded border border-amber-400/35 bg-amber-500/10 p-2 text-xs text-amber-300">
            {r.warnings.map((w, i) => <li key={i}>{w}</li>)}
          </ul>
        )}
        <dl className="grid grid-cols-2 gap-x-6 md:grid-cols-4">
          <KV label="Tests">{t.tests}</KV>
          <KV label="Passed">{t.passed}</KV>
          <KV label="Failed">{t.failed}</KV>
          <KV label="Errors">{t.errors}</KV>
          <KV label="Skipped">{t.skipped}</KV>
          <KV label="Duration">{t.duration_seconds == null ? 'unknown' : `${t.duration_seconds} s`}</KV>
          <KV label="Line coverage">{r.coverage ? `${pct(r.coverage.percent)} (${r.coverage.covered} / ${r.coverage.lines})` : 'unknown'}</KV>
        </dl>
        <dl className="mt-2">
          <KV label="Uploaded">{when(r.uploaded_at)} by {r.uploaded_by ?? 'unknown user'}</KV>
          <KV label="Commit (report)"><code className="text-xs">{r.commit_id ?? 'not given'}</code></KV>
          <KV label="Commit (audited)"><code className="text-xs">{r.run_commit ?? 'not recorded'}</code></KV>
        </dl>
        <ul className="mt-2 space-y-1 text-xs text-text-secondary">
          {r.files.map((f, i) => <li key={i} className="break-all">{f.name} ({f.format}, {f.bytes} bytes) sha256 <code>{f.sha256}</code></li>)}
        </ul>
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Failing tests ({t.failed + t.errors})</h3>
        <Failures key={r.report_id} items={r.failures} total={t.failed + t.errors} />
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Compared with the previous report for this target</h3>
        {!c ? <Empty>There is no earlier report for this target to compare with.</Empty> : (
          <>
            <p className="mb-2 text-xs text-text-secondary">
              Previous upload: {when(c.previous.uploaded_at)}, commit {c.previous.commit_id?.slice(0, 12) ?? 'not given'}{c.previous.run_id !== r.run_id ? ', attached to another run' : ''}.
              Tests added: {c.tests_added}; no longer in the report: {c.tests_removed}. Line coverage: {pct(c.coverage_percent.previous)} then, {pct(c.coverage_percent.current)} now (reports may measure different files).
            </p>
            <div className="grid gap-2 md:grid-cols-2">
              <Changes label="Newly failing" group={c.newly_failing} />
              <Changes label="Fixed" group={c.fixed} />
              <Changes label="Still failing" group={c.still_failing} />
              <Changes label="Failing, not in the previous report" group={c.failing_not_in_previous} />
              <Changes label="Previously failing, now skipped" group={c.previously_failing_now_skipped} />
              <Changes label="Previously failing, not in this report" group={c.previously_failing_not_in_report} />
            </div>
          </>
        )}
      </GlassCard>
      <h3 className="text-sm font-medium">Coverage</h3>
      <CoverageSection report={r} />
    </div>
  );
}

/** Upload and read test results for one audit run. Without an upload the results are unknown. */
export function TestReports({ runId }: { runId: string }) {
  const list = useTestReports(runId);
  const [chosen, setChosen] = useState<string | null>(null);
  const reports = list.data?.items ?? [];
  const current = reports.find((r) => r.report_id === chosen)?.report_id ?? reports[0]?.report_id;
  return (
    <section aria-label="Test reports" className="space-y-3">
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Upload test results for this audit run</h3>
        <UploadForm runId={runId} onUploaded={(r) => setChosen(r.report_id)} />
      </GlassCard>
      {list.isLoading ? <LoadingSpinner /> : list.error ? <ErrorBox error={list.error} onRetry={() => list.refetch()} /> : !current ? (
        <GlassCard><Empty>No test report has been uploaded for this run, so pass/fail and coverage are unknown.</Empty></GlassCard>
      ) : (
        <>
          {reports.length > 1 && (
            <label className="block text-xs text-text-secondary">
              Report
              <select value={current} onChange={(e) => setChosen(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
                {reports.map((r, i) => <option key={r.report_id} value={r.report_id}>{when(r.uploaded_at)}{i === 0 ? ' (latest)' : ''} - {r.totals.failed + r.totals.errors} failing of {r.totals.tests}</option>)}
              </select>
            </label>
          )}
          <ReportDetail key={current} reportId={current} />
        </>
      )}
    </section>
  );
}
