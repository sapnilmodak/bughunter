'use client';

import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { cspmApi, type CSPMScanMode, type CSPMListItem } from '@/lib/api/cspm';
import { NeonButton } from '@/components/ui/NeonButton';
import { ConsoleHeader } from '@/components/console';
import { Upload, Cloud } from 'lucide-react';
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

const MODE_LABEL: Record<CSPMScanMode, string> = {
  terraform: 'Terraform',
  cloudformation: 'CloudFormation',
  helm: 'Helm',
};

export default function CSPMListPage() {
  return (
    <TenantGate>
      <CSPMListView />
    </TenantGate>
  );
}

function CSPMListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['cspm-scans'],
    queryFn: () => cspmApi.list(),
    refetchInterval: (query) => (query.state.data?.some((s) => s.status === 'running') ? 2000 : false),
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const resources = scans.reduce((sum, s) => sum + (s.statistics?.resources_scanned || 0), 0);
    const findings = scans.reduce((sum, s) => sum + (s.statistics?.finding_count || 0), 0);
    const crit = scans.reduce((sum, s) => sum + (s.statistics?.counts_by_severity?.critical || 0), 0);
    return { running, resources, findings, crit };
  }, [scans]);

  const columns: Col<CSPMListItem>[] = [
    {
      key: 'target',
      header: 'Template',
      cell: (s) => <NameCell href={`/cspm/${s.scan_id}`} name={s.file_path} sub={`ID ${s.scan_id.slice(0, 10)}`} />,
    },
    { key: 'mode', header: 'Format', cell: (s) => <Tag>{MODE_LABEL[s.scan_mode] || s.scan_mode}</Tag> },
    {
      key: 'status',
      header: 'Status',
      cell: (s) => (
        <LiveStatus status={s.status} listKey={['cspm-scans']} scanId={s.scan_id} fetchProgress={() => cspmApi.getProgress(s.scan_id)} />
      ),
    },
    { key: 'risk', header: 'Risk', cell: (s) => <RiskCell score={s.statistics?.risk_score} band={s.statistics?.risk_band} /> },
    { key: 'sev', header: 'Severity mix', cell: (s) => <div style={{ minWidth: 90 }}><SeverityBar counts={s.statistics?.counts_by_severity || {}} /></div> },
    { key: 'res', header: 'Resources', num: true, cell: (s) => <Num value={s.statistics?.resources_scanned} /> },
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
          onDelete={() => cspmApi.delete(s.scan_id)}
          invalidate={[['cspm-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'CSPM']}
        title="Cloud Security Posture"
        icon={Cloud}
        subtitle="Terraform, CloudFormation, and Helm chart misconfiguration scanning."
        actions={
          <Link href="/cspm/upload">
            <NeonButton>
              <Upload className="w-4 h-4 mr-2" />
              New Scan
            </NeonButton>
          </Link>
        }
      />

      <ScannerList
        noun="scan"
        stripLabel="CSPM summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/cspm/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id} ${MODE_LABEL[s.scan_mode] || ''}`}
        searchPlaceholder="Search scans by file..."
        newHref="/cspm/upload"
        newLabel="Run your first scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={Cloud}
        emptyText="Upload a Terraform, CloudFormation, or Helm definition to scan for misconfigurations."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All CSPM scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Resources', value: totals.resources.toLocaleString(), sub: 'Scanned in total' },
          { label: 'Findings', value: totals.findings, sub: 'Misconfigurations', tone: 'amber' },
          { label: 'Critical', value: totals.crit, sub: 'Needs immediate fix', tone: 'red' },
        ]}
      />
    </div>
  );
}
