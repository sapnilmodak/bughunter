'use client';

import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { codeAuditApi, type CodeAuditListItem } from '@/lib/api/code-audit';
import { NeonButton } from '@/components/ui/NeonButton';
import { ConsoleHeader } from '@/components/console';
import { Upload, FileCode2 } from 'lucide-react';
import Link from 'next/link';
import {
  ScannerList,
  NameCell,
  RiskCell,
  Num,
  RelTime,
  SeverityBar,
  Tag,
  type Col,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, LiveStatus } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

function sourceLabel(sourceType?: string) {
  return sourceType === 'xlsx_workbook' ? 'Evidence workbook' : sourceType === 'zip_source' ? 'Source ZIP' : 'Code audit';
}

export default function CodeAuditListPage() {
  return (
    <TenantGate>
      <CodeAuditListView />
    </TenantGate>
  );
}

function CodeAuditListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['code-audits'],
    queryFn: () => codeAuditApi.list(),
    refetchInterval: (query) => (query.state.data?.some((a) => a.status === 'running') ? 2000 : false),
  });

  const audits = data || [];

  const totals = useMemo(() => {
    const running = audits.filter((a) => a.status === 'running').length;
    const files = audits.reduce((sum, a) => sum + (a.statistics?.files_scanned || 0), 0);
    const findings = audits.reduce((sum, a) => sum + (a.statistics?.finding_count || 0), 0);
    const confirmed = audits.reduce((sum, a) => sum + (a.statistics?.confirmed_count || 0), 0);
    return { running, files, findings, confirmed };
  }, [audits]);

  const columns: Col<CodeAuditListItem>[] = [
    {
      key: 'target',
      header: 'Source',
      cell: (a) => (
        <NameCell
          href={`/code-audit/${a.audit_id}`}
          name={a.file_path}
          tag={<Tag>{sourceLabel(a.statistics?.source_type)}</Tag>}
          sub={
            (a.statistics?.evidence_count ?? 0) > 0
              ? `${a.statistics?.evidence_count} evidence rows${(a.statistics?.workbook_sheet_count ?? 0) > 0 ? ` - ${a.statistics?.workbook_sheet_count} sheets` : ''}`
              : undefined
          }
        />
      ),
    },
    {
      key: 'status',
      header: 'Status',
      cell: (a) => (
        <LiveStatus status={a.status} listKey={['code-audits']} scanId={a.audit_id} fetchProgress={() => codeAuditApi.getProgress(a.audit_id)} />
      ),
    },
    { key: 'score', header: 'Honesty score', cell: (a) => <RiskCell score={a.statistics?.honesty_score} band={a.statistics?.honesty_band} /> },
    {
      key: 'verdict',
      header: 'Verdict',
      cell: (a) =>
        a.statistics?.final_verdict ? (
          <span className="tz-ellipsis" style={{ maxWidth: 200 }} title={a.statistics.final_verdict}>
            {a.statistics.final_verdict}
          </span>
        ) : (
          <span className="tz-muted">-</span>
        ),
    },
    { key: 'sev', header: 'Severity mix', cell: (a) => <div style={{ minWidth: 90 }}><SeverityBar counts={a.statistics?.counts_by_severity || {}} /></div> },
    { key: 'files', header: 'Files', num: true, cell: (a) => <Num value={a.statistics?.files_scanned} /> },
    {
      key: 'confirmed',
      header: 'Confirmed',
      num: true,
      cell: (a) => <Num value={a.statistics?.confirmed_count ?? a.statistics?.finding_count} tone={typeof a.statistics?.confirmed_count === 'number' ? 'red' : undefined} />,
    },
    { key: 'review', header: 'Needs review', num: true, cell: (a) => <Num value={a.statistics?.needs_review_count} tone="amber" /> },
    { key: 'created', header: 'Created', cell: (a) => <RelTime value={a.created_at} /> },
    {
      key: 'actions',
      header: '',
      cell: (a) => (
        <DeleteScanButton
          compact
          noun="audit"
          name={a.file_path || a.audit_id}
          status={a.status}
          onDelete={() => codeAuditApi.delete(a.audit_id)}
          invalidate={[['code-audits']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Code Audit']}
        title="Code Audit"
        icon={FileCode2}
        subtitle="Evidence-backed codebase honesty audits from source ZIPs and evidence workbooks."
        actions={
          <Link href="/code-audit/upload">
            <NeonButton>
              <Upload className="w-4 h-4 mr-2" />
              New Audit
            </NeonButton>
          </Link>
        }
      />

      <ScannerList
        noun="audit"
        stripLabel="Code audit summary"
        rows={audits}
        rowId={(a) => a.audit_id}
        rowHref={(a) => `/code-audit/${a.audit_id}`}
        columns={columns}
        searchText={(a) => `${a.file_path} ${a.audit_id}`}
        searchPlaceholder="Search audits by file..."
        newHref="/code-audit/upload"
        newLabel="Run your first audit"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={FileCode2}
        emptyText="Upload a source ZIP or evidence workbook to run a codebase honesty audit."
        strip={[
          { label: 'Total audits', value: audits.length, sub: 'All code audits' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Files scanned', value: totals.files.toLocaleString(), sub: 'Across all audits' },
          { label: 'Confirmed', value: totals.confirmed, sub: 'Proven by the verification gate', tone: 'red' },
          { label: 'Findings', value: totals.findings, sub: 'Confirmed + review', tone: 'amber' },
        ]}
      />
    </div>
  );
}
