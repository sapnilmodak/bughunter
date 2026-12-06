'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { mobileApi, type MobilePlatform, type MobileListItem } from '@/lib/api/mobile';
import { NeonButton } from '@/components/ui/NeonButton';
import { Upload, Smartphone } from 'lucide-react';
import Link from 'next/link';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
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

const PLATFORM_LABEL: Record<MobilePlatform, string> = {
  android: 'Android (APK)',
  ios: 'iOS (IPA)',
};

export default function MobileListPage() {
  return (
    <TenantGate>
      <MobileList />
    </TenantGate>
  );
}

function MobileList() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['mobile-scans'],
    queryFn: () => mobileApi.list(),
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.status === 'running') ? 2000 : false,
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const android = scans.filter((s) => s.platform === 'android').length;
    const ios = scans.filter((s) => s.platform === 'ios').length;
    const findings = scans.reduce((n, s) => n + (s.statistics?.finding_count || 0), 0);
    return { running, android, ios, findings };
  }, [scans]);

  const columns: Col<MobileListItem>[] = [
    {
      key: 'target',
      header: 'Application',
      cell: (s) => (
        <NameCell
          href={`/mobile/${s.scan_id}`}
          name={s.statistics?.package_identifier || s.file_path}
          sub={s.statistics?.package_identifier ? s.file_path : `ID ${s.scan_id.slice(0, 10)}`}
        />
      ),
    },
    { key: 'platform', header: 'Platform', cell: (s) => <Tag>{PLATFORM_LABEL[s.platform] || s.platform}</Tag> },
    { key: 'status', header: 'Status', cell: (s) => <LiveStatus status={s.status} listKey={['mobile-scans']} scanId={s.scan_id} fetchProgress={() => mobileApi.getProgress(s.scan_id)} /> },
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
          name={s.statistics?.package_identifier || s.file_path || s.scan_id}
          status={s.status}
          onDelete={() => mobileApi.delete(s.scan_id)}
          invalidate={[['mobile-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', "Mobile"]} title="Mobile" icon={Smartphone} subtitle="Android APK and iOS IPA static security analysis" actions={<><Link href="/mobile/upload">
          <NeonButton>
            <Upload className="w-4 h-4 mr-2" />
            New Scan
          </NeonButton>
        </Link></>} />

      <ScannerList
        noun="scan"
        stripLabel="Mobile summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/mobile/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id} ${s.statistics?.package_identifier || ''}`}
        searchPlaceholder="Search scans..."
        newHref="/mobile/upload"
        newLabel="Run Your First Scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={Smartphone}
        emptyText="Upload an Android APK or iOS IPA to analyse its manifest, permissions and binary hardening."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All mobile scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Android', value: totals.android, sub: 'APK packages' },
          { label: 'iOS', value: totals.ios, sub: 'IPA packages' },
          { label: 'Findings', value: totals.findings, sub: 'Across all scans', tone: 'red' },
        ]}
      />
    </div>
  );
}
