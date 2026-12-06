'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { secretsApi, type SecretsListItem } from '@/lib/api/secrets';
import { NeonButton } from '@/components/ui/NeonButton';
import { Upload, KeyRound, GitBranch } from 'lucide-react';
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

export default function SecretsListPage() {
  return (
    <TenantGate>
      <SecretsListView />
    </TenantGate>
  );
}

function SecretsListView() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['secrets-scans'],
    queryFn: () => secretsApi.list(),
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.status === 'running') ? 2000 : false,
  });

  const scans = data || [];

  const totals = useMemo(() => {
    const running = scans.filter((s) => s.status === 'running').length;
    const findings = scans.reduce((n, s) => n + (s.statistics?.finding_count || 0), 0);
    const critical = scans.reduce((n, s) => n + (s.statistics?.counts_by_severity?.critical || 0) + (s.statistics?.counts_by_severity?.high || 0), 0);
    const history = scans.filter((s) => s.statistics?.git_history_scanned).length;
    return { running, findings, critical, history };
  }, [scans]);

  const columns: Col<SecretsListItem>[] = [
    {
      key: 'target',
      header: 'Target',
      cell: (s) => (
        <NameCell
          href={`/secrets/${s.scan_id}`}
          name={s.file_path}
          sub={`ID ${s.scan_id.slice(0, 10)}`}
          tag={
            s.statistics?.git_history_scanned ? (
              <Tag tone="accent" title={`${s.statistics.commits_scanned ?? 0} commits scanned`}>
                <GitBranch style={{ width: 11, height: 11, marginRight: 4 }} />
                {s.statistics.commits_scanned ?? 0} commits
              </Tag>
            ) : undefined
          }
        />
      ),
    },
    {
      key: 'status',
      header: 'Status',
      cell: (s) => (
        <LiveStatus status={s.status} listKey={['secrets-scans']} scanId={s.scan_id} fetchProgress={() => secretsApi.getProgress(s.scan_id)} />
      ),
    },
    { key: 'risk', header: 'Risk', cell: (s) => <RiskCell score={s.statistics?.risk_score} band={s.statistics?.risk_band} /> },
    { key: 'sev', header: 'Severity mix', cell: (s) => <div style={{ minWidth: 90 }}><SeverityBar counts={s.statistics?.counts_by_severity || {}} /></div> },
    { key: 'files', header: 'Files', num: true, cell: (s) => <Num value={s.statistics?.files_scanned} /> },
    { key: 'findings', header: 'Secrets', num: true, cell: (s) => <Num value={s.statistics?.finding_count} tone="red" /> },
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
          onDelete={() => secretsApi.delete(s.scan_id)}
          invalidate={[['secrets-scans']]}
        />
      ),
    },
  ];

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', "Secrets"]} title="Secrets" subtitle="Working-tree + git-history secrets scans (cloud keys, private keys, connection strings, SaaS tokens)" actions={<><Link href="/secrets/incidents">
          <NeonButton variant="secondary">
            <KeyRound className="w-4 h-4 mr-2" />
            Leaked credential register
          </NeonButton>
        </Link><Link href="/secrets/upload">
          <NeonButton>
            <Upload className="w-4 h-4 mr-2" />
            New Scan
          </NeonButton>
        </Link></>} />

      <ScannerList
        noun="scan"
        stripLabel="Secrets summary"
        rows={scans}
        rowId={(s) => s.scan_id}
        rowHref={(s) => `/secrets/${s.scan_id}`}
        columns={columns}
        searchText={(s) => `${s.file_path} ${s.scan_id}`}
        searchPlaceholder="Search scans..."
        newHref="/secrets/upload"
        newLabel="Run Your First Scan"
        isLoading={isLoading}
        isError={isError}
        error={error}
        onRetry={() => void refetch()}
        emptyIcon={KeyRound}
        emptyText="Upload a repository (include .git to also scan history) to look for leaked credentials."
        strip={[
          { label: 'Total scans', value: scans.length, sub: 'All secrets scans' },
          { label: 'Running', value: totals.running, sub: totals.running ? 'In progress now' : 'None active' },
          { label: 'Secrets found', value: totals.findings, sub: 'Across all scans', tone: 'red' },
          { label: 'Critical + high', value: totals.critical, sub: 'Revoke first', tone: 'red' },
          { label: 'With git history', value: totals.history, sub: 'Commit history scanned' },
        ]}
      />
    </div>
  );
}
