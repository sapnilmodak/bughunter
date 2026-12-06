'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { cspmApi, type CSPMFinding } from '@/lib/api/cspm';
import { AlertTriangle, ShieldCheck } from 'lucide-react';
import {
  AiReviewCard,
  Block,
  CategoryTiles,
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
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';
import { useRouter } from 'next/navigation';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type CategoryFilter = 'all' | 'public_exposure' | 'iam_overpermission' | 'encryption' | 'logging';

const CATEGORY_LABEL: Record<string, string> = {
  public_exposure: 'Public Exposure',
  iam_overpermission: 'IAM Over-Permission',
  encryption: 'Encryption Gaps',
  logging: 'Logging Gaps',
};

const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const;

export default function CSPMResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <CSPMResultsView {...props} />
    </TenantGate>
  );
}

function CSPMResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [isDownloading, setIsDownloading] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>('all');

  const { data: scan, isLoading } = useQuery({
    queryKey: ['cspm-scan', params.id],
    queryFn: () => cspmApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['cspm-scan', params.id],
    status: scan?.status,
    fetchProgress: () => cspmApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await cspmApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-cspm-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  const visibleFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.findings || []).filter((f: CSPMFinding) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        f.resource_name.toLowerCase().includes(q) ||
        f.resource_type.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.file.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter, categoryFilter]);

  const columns: Col<CSPMFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    {
      key: 'res',
      header: 'Resource',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 280 }} title={`${f.resource_type}${f.resource_name ? `: ${f.resource_name}` : ''}`}>
            {f.resource_type}
          </span>
          {f.resource_name && <span className="tz-cell-sub">{f.resource_name}</span>}
        </div>
      ),
    },
    { key: 'cat', header: 'Category', cell: (f) => <Tag>{CATEGORY_LABEL[f.category] || f.category}</Tag> },
    { key: 'desc', header: 'Description', cell: (f) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 440 }} title={f.description}>{f.description}</span> },
    { key: 'file', header: 'File', cell: (f) => <span className="tz-ellipsis tz-mono tz-muted" style={{ maxWidth: 220 }} title={f.file}>{f.file}</span> },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Analysis', 'CSPM', 'Detail']}
      title="CSPM Scan"
      subtitle={scan?.file_path ?? (isLoading ? 'Loading scan...' : undefined)}
      pills={scan ? <Tag>{scan.scan_mode}</Tag> : undefined}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            <DeleteScanButton
              noun="scan"
              name={scan.file_path || params.id}
              status={scan.status}
              onDelete={() => cspmApi.delete(params.id)}
              invalidate={[['cspm-scans']]}
              onDeleted={() => router.push('/cspm')}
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
          {results.templates_best_effort > 0 && (
            <Notice>
              {results.templates_best_effort} Helm template file(s) were parsed via best-effort
              placeholder substitution - Go-template control flow (if/range/with) could not be
              evaluated, so findings in those files are based on an approximated document.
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
            summaryText={results.truncated ? 'Findings list truncated' : results.summary}
            extra={[
              {
                label: 'Coverage',
                value: `${results.resources_scanned.toLocaleString()} resources`,
                sub: `${results.files_parsed.length} file(s) parsed${results.files_skipped.length > 0 ? `, ${results.files_skipped.length} skipped` : ''}`,
              },
            ]}
          />

          {results.files_skipped.length > 0 && (
            <p className="sk-hint" style={{ margin: 0 }}>Skipped: {results.files_skipped.join(', ')}</p>
          )}

          {results.ai_review && <AiReviewCard review={results.ai_review} />}

          {results.findings.length === 0 ? (
            <section className="tz-card">
              <EmptyBlock icon={ShieldCheck} title="No misconfigurations found" text="No misconfigurations found." />
            </section>
          ) : (
            <section className="tz-card">
              <div className="tz-card-head">
                <h2 className="tz-card-title">Findings ({visibleFindings.length})</h2>
              </div>
              <div style={{ padding: 12 }}>
                <CategoryTiles
                  active={categoryFilter === 'all' ? null : categoryFilter}
                  onToggle={(id) => setCategoryFilter(categoryFilter === id ? 'all' : (id as CategoryFilter))}
                  items={(['public_exposure', 'iam_overpermission', 'encryption', 'logging'] as const).map((cat) => ({
                    id: cat,
                    label: CATEGORY_LABEL[cat],
                    count: results.counts_by_category[cat] || 0,
                    icon: AlertTriangle,
                  }))}
                />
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
              />
              <ExpandTable
                label="Cloud misconfigurations"
                rows={visibleFindings}
                columns={columns}
                minWidth={860}
                maxHeight={640}
                rowKey={(f, i) => `${f.file}-${f.resource_type}-${f.resource_name}-${i}`}
                renderDetail={(f) => (
                  <>
                    <ScannerEvidence assessment={f.assessment} />
                    <Block label="Description">
                      <p>{f.description}</p>
                    </Block>
                    <div className="sk-detail-grid">
                      <Block label="Resource">
                        <span className="sk-file">{f.resource_type}{f.resource_name ? `: ${f.resource_name}` : ''}</span>
                      </Block>
                      <Block label="File">
                        <span className="sk-file">{f.file}</span>
                      </Block>
                    </div>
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
