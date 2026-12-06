'use client';

import { useQuery } from '@tanstack/react-query';
import { scannerModulesApi } from '@/lib/api/scanner-modules';
import { DeleteScanButton } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus, progressPercent } from '@/components/features/scan-lifecycle/logic';
import { ExportActions } from './ExportActions';
import { summarizeSarif } from './sarif';
import { Banner, Chip, Drawer, MiniStat, SkeletonRows, TableShell, Trunc, absTime } from './ui';

const asText = (v: unknown) => (typeof v === 'string' || typeof v === 'number' ? String(v) : '');

/** One module run: live status, findings, imported SARIF results, raw payload and delete. */
export function RunDetail({ runId, onClose }: { runId: string | null; onClose: () => void }) {
  const query = useQuery({
    queryKey: ['scanner-intelligence', 'scanner-module-run', runId],
    queryFn: () => scannerModulesApi.getRun(runId as string),
    enabled: Boolean(runId),
    refetchInterval: (q) => (isLiveStatus(q.state.data?.status) ? 2000 : false),
  });
  const run = query.data;
  const results = (run?.results || {}) as Record<string, unknown>;
  const findings = Array.isArray(results.findings) ? (results.findings as Array<Record<string, unknown>>) : [];
  const sarif = results.sarif ? summarizeSarif(results.sarif) : null;
  const pct = progressPercent(run?.progress);

  return (
    <Drawer
      open={Boolean(runId)}
      onClose={onClose}
      title={run ? `Module run - ${run.module_id}` : 'Module run'}
      subtitle={runId || undefined}
      width={760}
      footer={
        run ? (
          <>
            {run.status === 'completed' ? (
              <span className="mr-auto flex flex-wrap gap-3 text-xs">
                <a className="text-accent hover:underline" href={scannerModulesApi.sarifExportUrl(run.run_id)}>SARIF</a>
                <ExportActions runId={run.run_id} />
              </span>
            ) : null}
            <DeleteScanButton
              noun="run"
              adminOnly
              name={`${run.module_id} on ${run.target}`}
              status={run.status}
              onDelete={() => scannerModulesApi.deleteRun(run.run_id)}
              invalidate={[['scanner-intelligence', 'scanner-module-runs']]}
              onDeleted={onClose}
            />
          </>
        ) : undefined
      }
    >
      {query.isLoading ? (
        <SkeletonRows />
      ) : query.isError ? (
        <Banner tone="error">{(query.error as { message?: string })?.message || 'Could not load the run'}</Banner>
      ) : run ? (
        <div className="space-y-4">
          <p className="break-all text-sm text-text-primary">{run.target}</p>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <MiniStat label="Status" value={run.status} />
            <MiniStat label="Progress" value={pct === null ? '-' : `${pct}%`} hint={run.progress?.stage} />
            <MiniStat label="Findings" value={run.statistics?.finding_count ?? '-'} />
            <MiniStat label="Risk score" value={run.statistics?.risk_score ?? '-'} />
          </div>
          <p className="text-xs text-text-muted">
            Started {absTime(run.created_at) || '-'}; last update {absTime(run.updated_at) || '-'}
          </p>
          {run.progress?.error ? <Banner tone="error">{run.progress.error}</Banner> : null}

          {findings.length > 0 ? (
            <section>
              <h3 className="mb-2 text-sm font-medium text-text-primary">Findings ({findings.length})</h3>
              <ul className="space-y-2">
                {findings.slice(0, 200).map((f, i) => (
                  <li key={i} className="rounded-lg border border-veil/10 bg-veil/[0.03] p-3">
                    <details>
                      <summary className="flex cursor-pointer items-center gap-2 text-sm text-text-primary">
                        <Chip>{asText(f.severity) || 'unrated'}</Chip>
                        <span className="min-w-0 flex-1 break-words">{asText(f.title) || asText(f.name) || asText(f.rule_id) || `Finding ${i + 1}`}</span>
                      </summary>
                      <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-all font-code text-[11px] text-text-secondary">
                        {JSON.stringify(f, null, 2)}
                      </pre>
                    </details>
                  </li>
                ))}
              </ul>
              {findings.length > 200 ? <p className="mt-2 text-xs text-text-muted">Showing the first 200. Export the run for the full set.</p> : null}
            </section>
          ) : sarif ? (
            <section>
              <h3 className="mb-2 text-sm font-medium text-text-primary">
                Imported SARIF results ({sarif.total}) from {sarif.tools.join(', ') || 'unknown tool'}
              </h3>
              {sarif.rows.length === 0 ? (
                <p className="text-xs text-text-muted">The imported document contains no results.</p>
              ) : (
                <TableShell minWidth={620}>
                  <thead>
                    <tr><th>Level</th><th>Rule</th><th>Location</th><th>Message</th></tr>
                  </thead>
                  <tbody>
                    {sarif.rows.map((r, i) => (
                      <tr key={i}>
                        <td><Chip>{r.level}</Chip></td>
                        <td className="max-w-[160px]"><Trunc text={r.ruleId} mono /></td>
                        <td className="max-w-[180px]"><Trunc text={r.location} mono /></td>
                        <td className="max-w-[260px]"><Trunc text={r.message} /></td>
                      </tr>
                    ))}
                  </tbody>
                </TableShell>
              )}
              {sarif.total > sarif.rows.length ? <p className="mt-2 text-xs text-text-muted">Showing the first {sarif.rows.length}.</p> : null}
            </section>
          ) : (
            <p className="text-xs text-text-muted">
              {isLiveStatus(run.status) ? 'The run is still in progress.' : 'This run recorded no findings.'}
            </p>
          )}

          <details>
            <summary className="cursor-pointer text-xs text-text-secondary">Raw run record</summary>
            <pre className="mt-2 max-h-96 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-veil/10 p-3 font-code text-[11px] text-text-secondary">
              {JSON.stringify(run, null, 2).slice(0, 100_000)}
            </pre>
          </details>
        </div>
      ) : null}
    </Drawer>
  );
}
