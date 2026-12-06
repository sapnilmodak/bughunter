'use client';

import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { scaApi, type SCAListItem } from '@/lib/api/sca';
import { NeonButton } from '@/components/ui/NeonButton';
import { ConsoleHeader } from '@/components/console';
import { Upload, Package } from 'lucide-react';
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

export default function SCAListPage() {
  return (
    <TenantGate>
      <SCAListView />
    </TenantGate>
  );
}

function SCAListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['sca-scans'],
    queryFn: () => scaApi.list(),
    refetchInterval: (query) => (query.state.data?.some((s) => s.status === 'running') ? 2000 : false),
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const deps = scans.reduce((sum, s) => sum + (s.statistics?.dependencies_scanned || 0), 0);
    const vulnerable = scans.reduce((sum, s) => sum + (s.statistics?.dependencies_vulnerable || 0), 0);
    const findings = scans.reduce((sum, s) => sum + (s.statistics?.finding_count || 0), 0);
    return { running, deps, vulnerable, findings };
  }, [scans]);

  const columns: Col<SCAListItem>[] = [
    {
      key: 'target',
      header: 'Manifest',
      cell: (s) => <NameCell href={`/sca/${s.scan_id}`} name={s.file_path} sub={Object.keys(s.statistics?.ecosystem_breakdown || {}).join(', ') || `ID ${s.scan_id.slice(0, 10)}`} />,
    },
    {
      key: 'status',
      header: 'Status',
      cell: (s) => (
        <LiveStatus status={s.status} listKey={['sca-scans']} scanId={s.scan_id} fetchProgress={() => scaApi.getProgress(s.scan_id)} />
      ),
    },
    { key: 'risk', header: 'Risk', cell: (s) => <RiskCell score={s.statistics?.risk_score} band={s.statistics?.risk_band} /> },
    { key: 'sev', header: 'Severity mix', cell: (s) => <div style={{ minWidth: 90 }}><SeverityBar counts={s.statistics?.counts_by_severity || {}} /></div> },
    { key: 'deps', header: 'Dependencies', num: true, cell: (s) => <Num value={s.statistics?.dependencies_scanned} /> },
    { key: 'vuln', header: 'Vulnerable', num: true, cell: (s) => <Num value={s.statistics?.dependencies_vulnerable} tone="amber" /> },
    { key: 'findings', header: 'Findings', num: true, cell: (s) => <Num value={s.statistics?.finding_count} tone="red" /> },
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
          onDelete={() => scaApi.delete(s.scan_id)}
          invalidate={[['sca-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'SCA']}
        title="Software Composition Analysis"
        icon={Package}
        subtitle="Dependency vulnerability scans via the live OSV.dev database."
        actions={
          <Link href="/sca/upload">
            <NeonButton>
              <Upload className="w-4 h-4 mr-2" />
              New Scan
            </NeonButton>
          </Link>
        }
      />

      <ScannerList
        noun="scan"
        stripLabel="SCA summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/sca/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id}`}
        searchPlaceholder="Search scans by file..."
        newHref="/sca/upload"
        newLabel="Run your first scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={Package}
        emptyText="Upload a dependency manifest to check it against the OSV.dev vulnerability database."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All SCA scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Dependencies', value: totals.deps.toLocaleString(), sub: 'Checked against OSV' },
          { label: 'Vulnerable deps', value: totals.vulnerable, sub: 'With a known advisory', tone: 'amber' },
          { label: 'Findings', value: totals.findings, sub: 'Advisories matched', tone: 'red' },
        ]}
      />
    </div>
  );
}
