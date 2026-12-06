'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { scaApi, type SCAFinding } from '@/lib/api/sca';
import { ShieldCheck } from 'lucide-react';
import {
  Block,
  Card,
  type Col,
  DetailSkeleton,
  DownloadButton,
  EmptyBlock,
  ExpandTable,
  ExtLink,
  FailedPanel,
  FilterBar,
  HeaderActions,
  Notice,
  NotFoundCard,
  ProgressPanel,
  Sev,
  SummaryStrip,
  Tag,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';
import { useRouter } from 'next/navigation';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'unknown';

const SEVS = ['critical', 'high', 'medium', 'low', 'unknown'] as const;

function reachabilityLabel(status?: string): string {
  if (status === 'reachable') return 'reachable';
  if (status === 'not_imported') return 'not imported';
  return 'unknown';
}

const REACH_TONE: Record<string, 'red' | 'green' | undefined> = { reachable: 'red', not_imported: 'green' };

export default function SCAResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <SCAResultsView {...props} />
    </TenantGate>
  );
}

function SCAResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [isDownloading, setIsDownloading] = useState(false);

  const { data: scan, isLoading } = useQuery({
    queryKey: ['sca-scan', params.id],
    queryFn: () => scaApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['sca-scan', params.id],
    status: scan?.status,
    fetchProgress: () => scaApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await scaApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-sca-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.findings || []).filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.package.toLowerCase().includes(q) ||
        f.vulnerability_id.toLowerCase().includes(q) ||
        f.summary.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter]);

  const columns: Col<SCAFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} score={f.cvss_score} /> },
    {
      key: 'pkg',
      header: 'Package',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 240 }} title={f.package}>{f.package}</span>
          <span className="tz-cell-sub">
            {f.installed_version || 'unresolved version'} - {f.ecosystem}
            {!f.direct ? ' - transitive' : ''}
          </span>
        </div>
      ),
    },
    { key: 'id', header: 'Advisory', cell: (f) => <span className="tz-mono">{f.vulnerability_id}</span> },
    { key: 'summary', header: 'Summary', cell: (f) => <span className="sk-clamp" style={{ minWidth: 240, maxWidth: 400 }} title={f.summary}>{f.summary}</span> },
    {
      key: 'fix',
      header: 'Fixed in',
      cell: (f) => (f.fixed_version ? <span className="tz-mono" style={{ color: 'var(--green)' }}>{f.fixed_version}</span> : <span className="tz-muted">none</span>),
    },
    {
      key: 'reach',
      header: 'Reachability',
      cell: (f) =>
        f.reachability?.supported ? (
          <Tag tone={REACH_TONE[f.reachability.status || 'unknown']} title={f.reachability.hint || undefined}>
            {reachabilityLabel(f.reachability.status)}
          </Tag>
        ) : (
          <span className="tz-muted">-</span>
        ),
    },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Analysis', 'SCA', 'Detail']}
      title="SCA Scan"
      subtitle={scan?.file_path ?? (isLoading ? 'Loading scan...' : undefined)}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            <DeleteScanButton
              noun="scan"
              name={scan.file_path || params.id}
              status={scan.status}
              onDelete={() => scaApi.delete(params.id)}
              invalidate={[['sca-scans']]}
              onDeleted={() => router.push('/sca')}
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
          {results.dependencies_unchecked > 0 && (
            <Notice>
              {results.dependencies_unchecked} dependencies could not be checked against
              OSV.dev (query failed) and are not reflected in these results or the risk
              score. Re-run the scan to get full coverage.
            </Notice>
          )}

          <SummaryStrip
            status={scan.status}
            target={scan.file_path}
            createdAt={scan.created_at}
            updatedAt={scan.updated_at}
            riskScore={results.risk_score}
            riskBand={results.risk_band}
            findingCount={results.findings.length}
            counts={results.counts_by_severity}
            summaryText={`${results.manifests_parsed.length} manifest(s) parsed${results.truncated ? ' - list truncated' : ''}`}
            extra={[
              {
                label: 'Dependencies',
                value: results.dependencies_scanned.toLocaleString(),
                sub: `${results.dependencies_vulnerable ?? 0} vulnerable`,
              },
            ]}
          />

          <Card title="Summary">
            <p className="tz-lead">{results.summary}</p>
            {Object.entries(results.ecosystem_breakdown || {}).length > 0 && (
              <div className="sk-chips" style={{ marginTop: 10 }} aria-label="Ecosystems">
                {Object.entries(results.ecosystem_breakdown).map(([eco, count]) => (
                  <Tag key={eco}>{eco} ({count})</Tag>
                ))}
              </div>
            )}
            {results.manifests_skipped.length > 0 && (
              <p className="sk-hint">Skipped (unrecognized): {results.manifests_skipped.join(', ')}</p>
            )}
          </Card>

          {results.findings.length === 0 ? (
            <section className="tz-card">
              <EmptyBlock icon={ShieldCheck} title="No known vulnerabilities" text="No known vulnerabilities found in the scanned dependencies." />
            </section>
          ) : (
            <section className="tz-card">
              <div className="tz-card-head">
                <h2 className="tz-card-title">Vulnerabilities ({visibleFindings.length})</h2>
              </div>
              <FilterBar
                search={searchQuery}
                onSearch={setSearchQuery}
                placeholder="Search package or CVE/GHSA id..."
                severities={SEVS}
                counts={results.counts_by_severity}
                severity={severityFilter}
                onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
                shown={visibleFindings.length}
                total={results.findings.length}
              />
              <ExpandTable
                label="Vulnerable dependencies"
                rows={visibleFindings}
                columns={columns}
                minWidth={900}
                maxHeight={640}
                rowKey={(f, i) => `${f.package}-${f.vulnerability_id}-${i}`}
                renderDetail={(f) => (
                  <>
                    <ScannerEvidence assessment={f.assessment} />
                    {f.details && (
                      <Block label="Details">
                        <p>{f.details}</p>
                      </Block>
                    )}
                    <div className="sk-detail-grid">
                      <Block label="Manifest">
                        <span className="sk-file">{f.manifest_file}</span>
                      </Block>
                      {f.reachability && (
                        <Block label="Reachability">
                          <p>
                            {f.reachability.supported ? reachabilityLabel(f.reachability.status) : 'not scored'}
                            {f.reachability.hint ? ` - ${f.reachability.hint}` : ''}
                          </p>
                        </Block>
                      )}
                      {f.fixed_version && (
                        <Block label="Fixed in">
                          <span className="sk-file" style={{ color: 'var(--green)' }}>{f.fixed_version}</span>
                        </Block>
                      )}
                      {f.cvss_vector && (
                        <Block label="CVSS vector">
                          <span className="sk-file">{f.cvss_vector}</span>
                        </Block>
                      )}
                      {f.aliases.length > 0 && (
                        <Block label="Aliases">
                          <span className="sk-file">{f.aliases.join(', ')}</span>
                        </Block>
                      )}
                    </div>
                    {f.references.length > 0 && (
                      <Block label="References">
                        <ul>
                          {f.references.slice(0, 5).map((ref) => (
                            <li key={ref}>
                              <ExtLink href={ref} />
                            </li>
                          ))}
                        </ul>
                      </Block>
                    )}
                  </>
                )}
              />
            </section>
          )}
        </>
      )}
    </div>
  );
}
