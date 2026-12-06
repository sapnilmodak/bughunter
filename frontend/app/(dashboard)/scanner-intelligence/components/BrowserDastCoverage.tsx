'use client';

import { GitCompare } from 'lucide-react';
import { authenticatedDastApi } from '@/lib/api/authenticated-dast';
import type { BrowserDastExecutionSummary, ScannerModuleRun } from '@/lib/api/scanner-modules';
import { Chip, MiniStat, RelTime, StatusLabel, TableShell, Trunc, type Tone } from './ui';

function statusTone(status: string): Tone {
  if (status === 'tested') return 'success';
  if (status === 'error') return 'error';
  if (status.startsWith('skipped')) return 'warn';
  return 'neutral';
}

/** One authenticated-browser-DAST run: coverage KPIs, attack matrix and (optional) role diff. */
export function BrowserDastCoverage({ run, summary, defaultOpen }: { run: ScannerModuleRun; summary: BrowserDastExecutionSummary; defaultOpen?: boolean }) {
  const attack = summary.attack_coverage;
  const crawl = summary.crawl_coverage;
  const login = summary.login_evidence;
  const matrix = summary.attack_coverage_matrix || [];
  const roleMatrix = summary.authz_role_matrix || [];
  const roleEvidence = summary.role_diff_evidence || [];
  const percent = attack?.coverage_percent ?? 0;

  return (
    <details open={defaultOpen} className="group rounded-lg border border-veil/10 bg-veil/[0.02]">
      <summary className="flex cursor-pointer list-none flex-wrap [&::-webkit-details-marker]:hidden items-center gap-x-3 gap-y-2 px-4 py-3">
        <span className="font-code text-xs text-text-muted">{run.run_id.slice(0, 8)}</span>
        <span className="min-w-0 flex-1 basis-48">
          <Trunc text={run.target} className="text-sm text-text-primary" />
        </span>
        <Chip tone={percent >= 70 ? 'success' : 'warn'}>{percent}% tested</Chip>
        {login?.success ? <Chip tone="info">Login proof</Chip> : null}
        {crawl?.auth_loss_detected ? <Chip tone="error">Auth loss</Chip> : null}
        <RelTime value={run.created_at} />
      </summary>

      <div className="space-y-4 border-t border-veil/10 p-4">
        <p className="text-xs text-text-muted">
          Final URL: <span title={login?.metadata?.final_url || ''}>{login?.metadata?.final_url || 'n/a'}</span> · cookies: {login?.metadata?.cookie_count ?? 0} · storage origins:{' '}
          {login?.metadata?.storage_origins ?? 0}
        </p>

        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-9">
          <MiniStat label="Discovered" value={attack?.total_discovered ?? 0} />
          <MiniStat label="Tested" value={attack?.tested ?? 0} tone="success" />
          <MiniStat label="Skipped" value={attack?.skipped ?? 0} tone="warn" />
          <MiniStat label="Requests" value={summary.requests_sent ?? 0} tone="accent" />
          <MiniStat label="Pages" value={crawl?.pages_crawled ?? summary.pages_crawled ?? 0} />
          <MiniStat label="Forms" value={crawl?.forms_discovered ?? 0} />
          <MiniStat label="Browser APIs" value={crawl?.browser_api_call_count ?? 0} />
          <MiniStat label="Logout skipped" value={crawl?.skipped_logout_links ?? 0} />
          <MiniStat label="Destructive skipped" value={crawl?.skipped_destructive_forms ?? 0} />
        </div>

        <TableShell minWidth={820} maxHeight={320}>
          <thead>
            <tr>
              <th>Status</th>
              <th>Source</th>
              <th>Method</th>
              <th>URL</th>
              <th className="num">Params</th>
              <th className="num">Req</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            {matrix.slice(0, 8).map((row) => (
              <tr key={row.key}>
                <td>
                  <StatusLabel tone={statusTone(row.status)}>{row.status.replace(/_/g, ' ')}</StatusLabel>
                </td>
                <td className="text-text-secondary">{row.source.replace(/_/g, ' ')}</td>
                <td>
                  <Chip>{row.method}</Chip>
                </td>
                <td className="max-w-[300px]">
                  <Trunc text={row.url} className="text-text-secondary" />
                </td>
                <td className="num text-text-muted">{row.parameters_tested.length || row.parameters.length}</td>
                <td className="num text-text-muted">{row.requests_sent}</td>
                <td className="max-w-[240px]">
                  <Trunc text={row.skip_reason || row.error} className="text-text-muted" />
                </td>
              </tr>
            ))}
            {matrix.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-6 text-center text-text-muted">
                  No endpoint coverage rows recorded for this run.
                </td>
              </tr>
            ) : null}
          </tbody>
        </TableShell>

        {roleMatrix.length > 0 ? (
          <div className="space-y-3 rounded-lg border border-accent/20 bg-accent/[0.04] p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <GitCompare className="h-4 w-4 text-accent" aria-hidden />
                <div>
                  <h4 className="text-sm font-semibold text-text-primary">Role Matrix Diff</h4>
                  <p className="text-xs text-text-secondary">
                    {summary.role_diff_status || 'matrix-tested'} · {String(summary.authz_diff_statistics?.matrix_rows || roleMatrix.length)} rows
                  </p>
                </div>
              </div>
              <a className="text-xs text-accent hover:underline" href={authenticatedDastApi.runReplayUrl(run.run_id)}>
                Export replay bundle
              </a>
            </div>
            <TableShell minWidth={860} maxHeight={320}>
              <thead>
                <tr>
                  <th>Endpoint</th>
                  <th>Method</th>
                  <th>Role responses</th>
                  <th>Response sample</th>
                </tr>
              </thead>
              <tbody>
                {roleMatrix.slice(0, 8).map((row, index) => (
                  <tr key={`${row.endpoint}-${index}`}>
                    <td className="max-w-[280px]">
                      <Trunc text={row.endpoint} className="text-text-secondary" />
                    </td>
                    <td>
                      <Chip>{row.method}</Chip>
                    </td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        {row.roles.map((role) => (
                          <Chip key={`${row.endpoint}-${role.role}`} tone={role.auth_loss ? 'error' : 'success'}>
                            {role.role}: {role.status_code ?? 'n/a'}
                          </Chip>
                        ))}
                      </div>
                    </td>
                    <td className="max-w-[300px]">
                      <Trunc text={row.roles.find((role) => role.body_sample)?.body_sample} mono className="text-text-muted" />
                    </td>
                  </tr>
                ))}
              </tbody>
            </TableShell>
            {roleEvidence.length > 0 ? (
              <details className="rounded-lg border border-veil/10 bg-shade/30 p-3">
                <summary className="cursor-pointer text-sm text-accent">Response diff evidence JSON</summary>
                <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg p-3 font-code text-[11px] text-text-secondary">
                  {JSON.stringify(roleEvidence.slice(0, 3), null, 2)}
                </pre>
              </details>
            ) : null}
          </div>
        ) : null}
      </div>
    </details>
  );
}
