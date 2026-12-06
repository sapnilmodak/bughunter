'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { secretsApi, type SecretFinding } from '@/lib/api/secrets';
import { GitCommit, ShieldCheck } from 'lucide-react';
import {
  AiReviewCard,
  Block,
  Card,
  ChipGroup,
  CodeBlock,
  type Col,
  DetailSkeleton,
  DownloadButton,
  EmptyBlock,
  ExpandTable,
  FailedPanel,
  FilterBar,
  HeaderActions,
  Notice,
  NotFoundCard,
  ProgressPanel,
  Sev,
  SummaryStrip,
  Tag,
  countBy,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';
import { useRouter } from 'next/navigation';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type SourceFilter = 'all' | 'working_tree' | 'git_history';

const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const;

function formatLiveStatus(pv: SecretFinding['provider_validation']): string {
  if (!pv) return 'not available';
  if (pv.live_status) return pv.live_status.replace(/_/g, ' ');
  if (pv.live_validation_supported) return 'available (gated)';
  return 'not supported';
}

function formatOfflineStatus(pv: SecretFinding['provider_validation']): string {
  if (!pv) return 'not available';
  if (typeof pv.offline_shape_validated === 'boolean') {
    return pv.offline_shape_validated ? 'shape matched' : 'not matched';
  }
  return 'not available';
}

export default function SecretsResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <SecretsResultsView {...props} />
    </TenantGate>
  );
}

function SecretsResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [sourceFilter, setSourceFilter] = useState<SourceFilter>('all');
  const [isDownloading, setIsDownloading] = useState(false);

  const { data: scan, isLoading } = useQuery({
    queryKey: ['secrets-scan', params.id],
    queryFn: () => secretsApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['secrets-scan', params.id],
    status: scan?.status,
    fetchProgress: () => secretsApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await secretsApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-secrets-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.findings || []).filter((f: SecretFinding) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (sourceFilter !== 'all' && f.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        f.file.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter, sourceFilter]);

  const sourceCounts = countBy(results?.findings || [], (f) => f.source);

  const columns: Col<SecretFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    {
      key: 'file',
      header: 'Location',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 320 }} title={`${f.file}${f.line > 0 ? `:${f.line}` : ''}`}>{f.file}</span>
          {f.line > 0 && <span className="tz-cell-sub">line {f.line}</span>}
        </div>
      ),
    },
    { key: 'desc', header: 'Secret type', cell: (f) => <span className="sk-clamp" style={{ minWidth: 200, maxWidth: 300 }} title={f.description}>{f.description}</span> },
    { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono tz-muted">{f.rule_id}</span> },
    {
      key: 'src',
      header: 'Source',
      cell: (f) =>
        f.source === 'git_history' ? <Tag tone="accent">git history</Tag> : <Tag>working tree</Tag>,
    },
    {
      key: 'snip',
      header: 'Redacted value',
      cell: (f) => <span className="tz-ellipsis tz-mono tz-muted" style={{ maxWidth: 180 }} title={f.redacted_snippet}>{f.redacted_snippet}</span>,
    },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Operations', 'Secrets', 'Detail']}
      title="Secrets Scan"
      subtitle={scan?.file_path ?? (isLoading ? 'Loading scan...' : undefined)}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            <DeleteScanButton
              noun="scan"
              name={scan.file_path || params.id}
              status={scan.status}
              onDelete={() => secretsApi.delete(params.id)}
              invalidate={[['secrets-scans']]}
              onDeleted={() => router.push('/secrets')}
            />
            {scan.status === 'completed' && <DownloadButton onClick={downloadReport} busy={isDownloading} />}
          </HeaderActions>
        ) : undefined
      }
    />
  );

  if (isLoading) {
    return (
      <div className="console-stack">
        {header}
        <DetailSkeleton />
      </div>
    );
  }

  if (!scan) {
    return (
      <div className="console-stack">
        {header}
        <NotFoundCard noun="Scan" />
      </div>
    );
  }

  return (
    <div className="console-stack">
      {header}

      {isLiveStatus(scan.status) && (
        <>
          <ProgressPanel stage={(live.progress ?? scan.progress)?.stage} percentage={(live.progress ?? scan.progress)?.percentage} />
          {live.error && <Notice>Live progress unavailable: {live.error}</Notice>}
        </>
      )}
      {scan.status === 'failed' && <FailedPanel error={scan.progress?.error} />}

      {scan.status === 'completed' && results && (
        <>
          <SummaryStrip
            status={scan.status}
            target={scan.file_path}
            createdAt={scan.created_at}
            updatedAt={scan.updated_at}
            riskScore={results.risk_score}
            riskBand={results.risk_band}
            findingCount={results.findings.length}
            counts={results.counts_by_severity}
            summaryText={results.truncated ? 'Findings list truncated' : undefined}
            extra={[
              {
                label: 'Coverage',
                value: `${results.files_scanned.toLocaleString()} files`,
                sub: results.git_history_scanned ? `${results.commits_scanned} commits scanned` : 'Working tree only',
              },
            ]}
          />

          <Card title="Summary">
            <p className="tz-lead">{results.summary}</p>
            {results.git_history_scanned && (
              <p className="sk-line" style={{ marginTop: 10, display: 'flex', gap: 6, alignItems: 'center' }}>
                <GitCommit style={{ width: 14, height: 14, color: 'var(--accent)' }} />
                Git history scanned: {results.commits_scanned} commits, {results.blobs_scanned} blobs ({results.loose_objects_parsed} loose objects, {results.packfiles_parsed} packfile(s))
              </p>
            )}
            {results.truncated && (
              <div style={{ marginTop: 10 }}>
                <Notice>Findings list truncated.</Notice>
              </div>
            )}
          </Card>

          {results.ai_review && <AiReviewCard review={results.ai_review} />}

          {results.findings.length === 0 ? (
            <section className="tz-card">
              <EmptyBlock icon={ShieldCheck} title="No secrets found" text="No secrets found." />
            </section>
          ) : (
            <section className="tz-card">
              <div className="tz-card-head">
                <h2 className="tz-card-title">Findings ({visibleFindings.length})</h2>
              </div>
              <FilterBar
                search={searchQuery}
                onSearch={setSearchQuery}
                placeholder="Search findings..."
                severities={SEVS}
                counts={results.counts_by_severity}
                severity={severityFilter}
                onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
                shown={visibleFindings.length}
                total={results.findings.length}
              >
                {results.git_history_scanned && (
                  <ChipGroup
                    label="Source"
                    value={sourceFilter}
                    onChange={setSourceFilter}
                    options={[
                      { id: 'all', label: 'All', n: results.findings.length },
                      { id: 'working_tree', label: 'Working Tree', n: sourceCounts.working_tree || 0 },
                      { id: 'git_history', label: 'Git History', n: sourceCounts.git_history || 0 },
                    ]}
                  />
                )}
              </FilterBar>
              <ExpandTable
                label="Secret findings"
                rows={visibleFindings}
                columns={columns}
                minWidth={880}
                maxHeight={640}
                rowKey={(f, i) => `${f.file}-${f.rule_id}-${i}`}
                renderDetail={(f) => {
                  const pv = f.provider_validation;
                  const showValidation =
                    pv &&
                    (typeof pv.offline_shape_validated === 'boolean' ||
                      typeof pv.live_status === 'string' ||
                      typeof pv.live_validation_supported === 'boolean');
                  return (
                    <>
                      <ScannerEvidence assessment={f.assessment} />
                      <Block label="Description">
                        <p>{f.description}</p>
                      </Block>
                      <CodeBlock title="Redacted snippet" code={f.redacted_snippet} maxHeight={140} />
                      <div className="sk-detail-grid">
                        {showValidation && (
                          <Block label="Provider validation">
                            <p>Offline: {formatOfflineStatus(pv)}</p>
                            <p>Live: {formatLiveStatus(pv)}</p>
                          </Block>
                        )}
                        {f.source === 'git_history' && f.commit_sha && (
                          <Block label="Introduced in commit">
                            <p>
                              <span className="sk-file">{f.commit_sha.slice(0, 8)}</span>
                              {f.author ? ` by ${f.author}` : ''}
                              {f.commit_date ? ` (${f.commit_date})` : ''}
                            </p>
                          </Block>
                        )}
                        {f.revocation_checklist && f.revocation_checklist.length > 0 && (
                          <Block label="Revoke recommended checklist">
                            <ol>
                              {f.revocation_checklist.map((step) => (
                                <li key={step}>{step}</li>
                              ))}
                            </ol>
                          </Block>
                        )}
                      </div>
                    </>
                  );
                }}
              />
            </section>
          )}
        </>
      )}
    </div>
  );
}
