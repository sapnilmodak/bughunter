'use client';

import { ScannerEvidence } from '@/components/features/scanner/ScannerEvidence';

import { ConsoleHeader } from '@/components/console';
import { use, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  containerApi,
  type ComposeFinding,
  type DockerfileFinding,
  type ImageFinding,
  type K8sFinding,
} from '@/lib/api/container';
import {
  AiReviewCard,
  Block,
  CodeBlock,
  type Col,
  DetailSkeleton,
  DownloadButton,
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

type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

const MODE_LABEL: Record<string, string> = {
  dockerfile: 'Dockerfile',
  image: 'Image',
  k8s_manifest: 'K8s Manifest',
  compose: 'Docker Compose',
  sshd_config: 'SSH config',
  nginx: 'nginx config',
};

export default function ContainerResultsPage(props: { params: Promise<{ id: string }> }) {
  return (
    <TenantGate>
      <ContainerResultsView {...props} />
    </TenantGate>
  );
}

function ContainerResultsView({ params: paramsPromise }: { params: Promise<{ id: string }> }) {
  const params = use(paramsPromise);
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [isDownloading, setIsDownloading] = useState(false);

  const { data: scan, isLoading } = useQuery({
    queryKey: ['container-scan', params.id],
    queryFn: () => containerApi.get(params.id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      // Live updates come from /progress below; this slow refetch is only a fallback.
      return status === 'completed' || status === 'failed' ? false : 15000;
    },
  });
  const router = useRouter();
  const live = useLiveProgress({
    queryKey: ['container-scan', params.id],
    status: scan?.status,
    fetchProgress: () => containerApi.getProgress(params.id),
  });

  const results = scan?.results;

  const downloadReport = async () => {
    setIsDownloading(true);
    try {
      const blob = await containerApi.exportPdf(params.id);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `anaveshak-container-${params.id}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } finally {
      setIsDownloading(false);
    }
  };

  const dockerfileFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.dockerfile_findings || []).filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return f.description.toLowerCase().includes(q) || f.rule_id.toLowerCase().includes(q);
    });
  }, [results, searchQuery, severityFilter]);

  const k8sFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.k8s_findings || []).filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.description.toLowerCase().includes(q) ||
        f.resource_name.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter]);

  const composeFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.compose_findings || []).filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.description.toLowerCase().includes(q) ||
        f.service.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter]);

  const imageFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (results?.image_findings || []).filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        f.package.toLowerCase().includes(q) || f.vulnerability_id.toLowerCase().includes(q)
      );
    });
  }, [results, searchQuery, severityFilter]);

  const mode = results?.scan_mode;
  const shown =
    mode === 'dockerfile'
      ? dockerfileFindings.length
      : mode === 'k8s_manifest'
        ? k8sFindings.length
        : mode === 'image'
          ? imageFindings.length
          : composeFindings.length;
  const total =
    mode === 'dockerfile'
      ? (results?.dockerfile_findings || []).length
      : mode === 'k8s_manifest'
        ? (results?.k8s_findings || []).length
        : mode === 'image'
          ? (results?.image_findings || []).length
          : (results?.compose_findings || []).length;

  const descCol = <T extends { description: string }>(): Col<T> => ({
    key: 'desc',
    header: 'Description',
    cell: (f) => <span className="sk-clamp" style={{ minWidth: 260, maxWidth: 460 }} title={f.description}>{f.description}</span>,
  });

  const dockerfileCols: Col<DockerfileFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    { key: 'line', header: 'Line', num: true, cell: (f) => f.line },
    { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono">{f.rule_id}</span> },
    descCol<DockerfileFinding>(),
  ];

  const k8sCols: Col<K8sFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    {
      key: 'res',
      header: 'Resource',
      cell: (f) => <span className="tz-ellipsis tz-mono" style={{ maxWidth: 260 }} title={`${f.resource_kind}/${f.resource_name}`}>{f.resource_kind}/{f.resource_name}</span>,
    },
    { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono">{f.rule_id}</span> },
    descCol<K8sFinding>(),
    { key: 'path', header: 'Path', cell: (f) => <span className="tz-ellipsis tz-mono tz-muted" style={{ maxWidth: 220 }} title={f.path}>{f.path}</span> },
  ];

  const composeCols: Col<ComposeFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} /> },
    { key: 'rule', header: 'Rule', cell: (f) => <span className="tz-mono">{f.rule_id}</span> },
    { key: 'svc', header: 'Service', cell: (f) => (f.service ? <span className="tz-mono">{f.service}</span> : <span className="tz-muted">-</span>) },
    descCol<ComposeFinding>(),
    { key: 'path', header: 'Path', cell: (f) => <span className="tz-ellipsis tz-mono tz-muted" style={{ maxWidth: 220 }} title={f.path}>{f.path}</span> },
  ];

  const imageCols: Col<ImageFinding>[] = [
    { key: 'sev', header: 'Severity', cell: (f) => <Sev severity={f.severity} score={f.cvss_score} /> },
    {
      key: 'pkg',
      header: 'Package',
      cell: (f) => (
        <div style={{ minWidth: 0 }}>
          <span className="tz-ellipsis tz-mono" style={{ maxWidth: 220 }} title={f.package}>{f.package}</span>
          <span className="tz-cell-sub">{f.installed_version} - {f.ecosystem}</span>
        </div>
      ),
    },
    { key: 'id', header: 'Advisory', cell: (f) => <span className="tz-mono">{f.vulnerability_id}</span> },
    { key: 'summary', header: 'Summary', cell: (f) => <span className="sk-clamp" style={{ minWidth: 240, maxWidth: 400 }} title={f.summary}>{f.summary}</span> },
    { key: 'fix', header: 'Fixed in', cell: (f) => (f.fixed_version ? <span className="tz-mono" style={{ color: 'var(--green)' }}>{f.fixed_version}</span> : <span className="tz-muted">none</span>) },
  ];

  const header = (
    <ConsoleHeader
      crumbs={['Operations', 'Container/IaC', 'Detail']}
      title="Container/IaC Scan"
      subtitle={scan?.file_path ?? (isLoading ? 'Loading scan...' : undefined)}
      pills={scan ? <Tag>{MODE_LABEL[scan.scan_mode] || scan.scan_mode}</Tag> : undefined}
      actions={
        scan ? (
          <HeaderActions status={scan.status}>
            <DeleteScanButton
              noun="scan"
              name={scan.file_path || params.id}
              status={scan.status}
              onDelete={() => containerApi.delete(params.id)}
              invalidate={[['container-scans']]}
              onDeleted={() => router.push('/container')}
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

  const sevOptions = (mode === 'image' ? ['critical', 'high', 'medium', 'low', 'unknown'] : ['critical', 'high', 'medium', 'low', 'info']) as readonly string[];

  const coverage =
    results && results.scan_mode === 'image'
      ? { value: `${results.packages_scanned.toLocaleString()} packages`, sub: `${results.layers_parsed} layer(s) parsed` }
      : results && results.scan_mode === 'k8s_manifest'
        ? { value: `${results.documents_parsed} document(s)`, sub: 'Parsed' }
        : results && results.scan_mode === 'compose'
          ? { value: `${results.documents_parsed} service(s)`, sub: 'Scanned' }
          : null;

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
              {results.dependencies_unchecked} packages could not be checked against OSV.dev
              (query failed) and are not reflected in these results or the risk score.
            </Notice>
          )}

          <SummaryStrip
            status={scan.status}
            target={scan.file_path}
            createdAt={scan.created_at}
            updatedAt={scan.updated_at}
            riskScore={results.risk_score}
            riskBand={results.risk_band}
            findingCount={total}
            counts={results.counts_by_severity}
            summaryText={results.summary}
            extra={[
              ...(coverage ? [{ label: 'Coverage', value: <span style={{ fontSize: 14, fontWeight: 500 }}>{coverage.value}</span>, sub: coverage.sub }] : [{ label: 'Mode', value: <span style={{ fontSize: 14, fontWeight: 500 }}>{MODE_LABEL[results.scan_mode] || results.scan_mode}</span>, sub: results.truncated ? 'List truncated' : undefined }]),
            ]}
          />

          {results.ai_review && <AiReviewCard review={results.ai_review} />}

          <section className="tz-card">
            <div className="tz-card-head">
              <h2 className="tz-card-title">Findings ({shown})</h2>
            </div>
            <FilterBar
              search={searchQuery}
              onSearch={setSearchQuery}
              placeholder="Search findings..."
              severities={sevOptions}
              counts={results.counts_by_severity}
              severity={severityFilter}
              onSeverity={(v) => setSeverityFilter(v as SeverityFilter)}
              shown={shown}
              total={total}
            />

            {results.scan_mode === 'dockerfile' && (
              <ExpandTable
                label="Dockerfile findings"
                rows={dockerfileFindings}
                columns={dockerfileCols}
                minWidth={720}
                maxHeight={640}
                rowKey={(f, i) => `${f.rule_id}-${f.line}-${i}`}
                renderDetail={(f) => (
                  <>
                    <ScannerEvidence assessment={f.assessment} />
                    <Block label="Description">
                      <p>{f.description}</p>
                    </Block>
                    {f.snippet && <CodeBlock title={`Line ${f.line}`} code={f.snippet} maxHeight={200} />}
                  </>
                )}
              />
            )}

            {results.scan_mode === 'k8s_manifest' && (
              <ExpandTable
                label="Kubernetes findings"
                rows={k8sFindings}
                columns={k8sCols}
                minWidth={860}
                maxHeight={640}
                rowKey={(f, i) => `${f.rule_id}-${f.resource_name}-${i}`}
                renderDetail={(f) => (
                  <>
                    <ScannerEvidence assessment={f.assessment} />
                    <Block label="Description">
                      <p>{f.description}</p>
                    </Block>
                    <Block label="Path">
                      <span className="sk-file">{f.path}</span>
                    </Block>
                  </>
                )}
              />
            )}

            {(results.scan_mode === 'compose' || results.scan_mode === 'sshd_config' || results.scan_mode === 'nginx') && (
              <ExpandTable
                label="Configuration findings"
                rows={composeFindings}
                columns={composeCols}
                minWidth={860}
                maxHeight={680}
                rowKey={(f, i) => `${f.rule_id}-${f.path}-${i}`}
                renderDetail={(f) => {
                  const poc = f.poc || {};
                  return (
                    <>
                      <ScannerEvidence assessment={f.assessment} />
                      <div className="sk-detail-grid">
                        <Block label="Impact">
                          <p>{f.impact}</p>
                        </Block>
                        <Block label="Fix">
                          <p>{f.remediation}</p>
                        </Block>
                        {poc.summary && (
                          <Block label="Proof of concept">
                            <p>{poc.summary}</p>
                          </Block>
                        )}
                      </div>
                      {poc.confirm && poc.confirm.length > 0 && (
                        <div>
                          <CodeBlock title="Confirm (safe, read-only)" code={poc.confirm.join('\n')} maxHeight={200} badge={<Tag tone="green">safe</Tag>} />
                          {poc.expected && <p className="sk-hint">Expected: {poc.expected}</p>}
                        </div>
                      )}
                      {poc.exploit && poc.exploit.length > 0 && (
                        <CodeBlock
                          title="Exploit (authorized only)"
                          code={poc.exploit.join('\n')}
                          maxHeight={200}
                          badge={<Tag tone="red">{poc.destructive ? 'destructive' : 'authorized only'}</Tag>}
                        />
                      )}
                      {poc.manual_steps && poc.manual_steps.length > 0 && (
                        <Block label="Manual steps">
                          <ol>
                            {poc.manual_steps.map((s, i) => (
                              <li key={i}>{s.replace(/^\d+\.\s*/, '')}</li>
                            ))}
                          </ol>
                        </Block>
                      )}
                      {f.references && f.references.length > 0 && (
                        <Block label="References">
                          <ul>
                            {f.references.map((ref) => (
                              <li key={ref}>
                                <ExtLink href={ref} />
                              </li>
                            ))}
                          </ul>
                        </Block>
                      )}
                    </>
                  );
                }}
              />
            )}

            {results.scan_mode === 'image' && (
              <ExpandTable
                label="Image package vulnerabilities"
                rows={imageFindings}
                columns={imageCols}
                minWidth={860}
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
                      <Block label="Layer">
                        <span className="sk-file">{f.source_layer}</span>
                      </Block>
                      {f.fixed_version && (
                        <Block label="Fixed in">
                          <span className="sk-file" style={{ color: 'var(--green)' }}>{f.fixed_version}</span>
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
            )}
          </section>
        </>
      )}
    </div>
  );
}
