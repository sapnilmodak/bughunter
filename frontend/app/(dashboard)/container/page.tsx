'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { containerApi, type ContainerScanMode, type ContainerScanListItem } from '@/lib/api/container';
import { NeonButton } from '@/components/ui/NeonButton';
import { Upload, Boxes } from 'lucide-react';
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

const MODE_LABEL: Record<ContainerScanMode, string> = {
  dockerfile: 'Dockerfile',
  image: 'Image',
  k8s_manifest: 'K8s Manifest',
  compose: 'Docker Compose',
  sshd_config: 'SSH config',
  nginx: 'nginx config',
};

export default function ContainerListPage() {
  return (
    <TenantGate>
      <ContainerListView />
    </TenantGate>
  );
}

function ContainerListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['container-scans'],
    queryFn: () => containerApi.list(),
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.status === 'running') ? 2000 : false,
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const findings = scans.reduce((n, s) => n + (s.statistics?.finding_count || 0), 0);
    const crit = scans.reduce((n, s) => n + (s.statistics?.counts_by_severity?.critical || 0), 0);
    const modes = new Set(scans.map((s) => s.scan_mode)).size;
    return { running, findings, crit, modes };
  }, [scans]);

  const columns: Col<ContainerScanListItem>[] = [
    {
      key: 'target',
      header: 'Target',
      cell: (s) => <NameCell href={`/container/${s.scan_id}`} name={s.file_path} sub={`ID ${s.scan_id.slice(0, 10)}`} />,
    },
    { key: 'mode', header: 'Mode', cell: (s) => <Tag>{MODE_LABEL[s.scan_mode] || s.scan_mode}</Tag> },
    {
      key: 'status',
      header: 'Status',
      cell: (s) => (
        <LiveStatus status={s.status} listKey={['container-scans']} scanId={s.scan_id} fetchProgress={() => containerApi.getProgress(s.scan_id)} />
      ),
    },
    { key: 'risk', header: 'Risk', cell: (s) => <RiskCell score={s.statistics?.risk_score} band={s.statistics?.risk_band} /> },
    { key: 'sev', header: 'Severity mix', cell: (s) => <div style={{ minWidth: 90 }}><SeverityBar counts={s.statistics?.counts_by_severity || {}} /></div> },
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
          onDelete={() => containerApi.delete(s.scan_id)}
          invalidate={[['container-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', "Container/IaC"]} title="Container/IaC" subtitle="Dockerfile lint, image CVE, and Kubernetes manifest scans" actions={<><Link href="/container/upload">
          <NeonButton>
            <Upload className="w-4 h-4 mr-2" />
            New Scan
          </NeonButton>
        </Link></>} />

      <ScannerList
        noun="scan"
        stripLabel="Container summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/container/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id} ${MODE_LABEL[s.scan_mode] || ''}`}
        searchPlaceholder="Search scans..."
        newHref="/container/upload"
        newLabel="Run Your First Scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={Boxes}
        emptyText="Upload a Dockerfile, image export, Kubernetes manifest or config file to scan it."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All container/IaC scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Scan modes', value: totals.modes, sub: 'Distinct formats used' },
          { label: 'Findings', value: totals.findings, sub: 'Across all scans', tone: 'amber' },
          { label: 'Critical', value: totals.crit, sub: 'Needs immediate fix', tone: 'red' },
        ]}
      />
    </div>
  );
}
