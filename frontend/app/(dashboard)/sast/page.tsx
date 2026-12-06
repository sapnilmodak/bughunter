'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { sastApi, type SASTListItem } from '@/lib/api/sast';
import { NeonButton } from '@/components/ui/NeonButton';
import { Upload, ScanSearch } from 'lucide-react';
import Link from 'next/link';
import {
  ScannerList,
  NameCell,
  RiskCell,
  Num,
  RelTime,
  SeverityBar,
  type Col,
} from '@/components/features/scanner/ScannerKit';
import { DeleteScanButton, LiveStatus } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { TenantGate } from '@/components/features/workspaces/TenantGate';

export default function SASTListPage() {
  return (
    <TenantGate>
      <SASTListView />
    </TenantGate>
  );
}

function SASTListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['sast-scans'],
    queryFn: () => sastApi.list(),
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.status === 'running') ? 2000 : false,
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const files = scans.reduce((n, s) => n + (s.statistics?.files_scanned || 0), 0);
    const confirmed = scans.reduce((n, s) => n + (s.statistics?.confirmed_count || 0), 0);
    const review = scans.reduce((n, s) => n + (s.statistics?.needs_review_count || 0), 0);
    return { running, files, confirmed, review };
  }, [scans]);

  const columns: Col<SASTListItem>[] = [
    {
      key: 'target',
      header: 'Target',
      cell: (s) => <NameCell href={`/sast/${s.scan_id}`} name={s.file_path} sub={`ID ${s.scan_id.slice(0, 10)}`} />,
    },
    {
      key: 'status',
      header: 'Status',
      cell: (s) => (
        <LiveStatus status={s.status} listKey={['sast-scans']} scanId={s.scan_id} fetchProgress={() => sastApi.getProgress(s.scan_id)} />
      ),
    },
    { key: 'risk', header: 'Risk', cell: (s) => <RiskCell score={s.statistics?.risk_score} band={s.statistics?.risk_band} /> },
    { key: 'sev', header: 'Severity mix', cell: (s) => <div style={{ minWidth: 90 }}><SeverityBar counts={s.statistics?.counts_by_severity || {}} /></div> },
    { key: 'files', header: 'Files', num: true, cell: (s) => <Num value={s.statistics?.files_scanned} /> },
    {
      key: 'confirmed',
      header: 'Confirmed',
      num: true,
      cell: (s) => <Num value={s.statistics?.confirmed_count ?? s.statistics?.finding_count} tone={typeof s.statistics?.confirmed_count === 'number' ? 'red' : undefined} />,
    },
    { key: 'review', header: 'Needs review', num: true, cell: (s) => <Num value={s.statistics?.needs_review_count} tone="amber" /> },
    { key: 'created', header: 'Created', cell: (s) => <RelTime value={s.created_at} /> },
    {
      key: 'actions',
      header: '',
      cell: (s) => (
        <DeleteScanButton
          compact
          noun="scan"
          name={s.file_path || s.scan_id}
          status={s.status}
          onDelete={() => sastApi.delete(s.scan_id)}
          invalidate={[['sast-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', "SAST"]} title="SAST" subtitle="Static vulnerability-pattern scans (SQLi, command injection, path traversal, SSRF, insecure deserialization, XSS, weak crypto)" actions={<><Link href="/sast/upload">
          <NeonButton>
            <Upload className="w-4 h-4 mr-2" />
            New Scan
          </NeonButton>
        </Link></>} />

      <ScannerList
        noun="scan"
        stripLabel="SAST summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/sast/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id}`}
        searchPlaceholder="Search scans by target or ID..."
        newHref="/sast/upload"
        newLabel="Run Your First Scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={ScanSearch}
        emptyText="Upload a codebase or point at a Git repository to scan it for injection, deserialization and crypto weaknesses."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All SAST scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Files scanned', value: totals.files.toLocaleString(), sub: 'Across all scans' },
          { label: 'Confirmed', value: totals.confirmed, sub: 'Dataflow-proven', tone: 'red' },
          { label: 'Needs review', value: totals.review, sub: 'Unproven matches', tone: 'amber' },
        ]}
      />
    </div>
  );
}
