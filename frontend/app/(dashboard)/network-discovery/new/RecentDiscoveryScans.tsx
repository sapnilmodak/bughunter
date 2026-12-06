'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { History } from 'lucide-react';
import { networkDiscoveryApi } from '@/lib/api/network-discovery';
import { Card, EmptyBlock, ErrorBlock, PanelSkeleton, RelTime, errMsg } from '@/components/features/analysis-kit';
import { DeleteScanButton, LiveStatus } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { isLiveStatus } from '@/components/features/scan-lifecycle/logic';

const LIST_KEY = ['network-discovery-list'];

/** Scan history for network discovery: open, watch progress, delete. */
export function RecentDiscoveryScans() {
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: LIST_KEY,
    queryFn: () => networkDiscoveryApi.list({ limit: 50 }),
    refetchInterval: (query) => (query.state.data?.some((s) => isLiveStatus(s.status)) ? 15000 : false),
  });

  return (
    <Card title="Scan history" icon={History} sub="The 50 most recent network discovery scans.">
      {isLoading ? (
        <PanelSkeleton rows={4} title={false} />
      ) : error ? (
        <ErrorBlock title="Could not load scan history" message={errMsg(error, 'Request failed')} onRetry={() => refetch()} />
      ) : !data?.length ? (
        <EmptyBlock icon={History} title="No scans yet" text="Scans you start appear here." />
      ) : (
        <div className="an-table-wrap">
          <table className="tz-table">
            <thead>
              <tr>
                <th>Target</th>
                <th>Status</th>
                <th className="tz-num">Hosts alive</th>
                <th className="tz-num">Open ports</th>
                <th>Created</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {data.map((s) => (
                <tr key={s.scan_id} className="tz-row-static">
                  <td>
                    <Link href={`/network-discovery/${s.scan_id}`} className="tz-cell-title tz-mono">
                      {s.target}
                    </Link>
                  </td>
                  <td>
                    <LiveStatus
                      status={s.status}
                      listKey={LIST_KEY}
                      scanId={s.scan_id}
                      fetchProgress={() => networkDiscoveryApi.getProgress(s.scan_id)}
                    />
                  </td>
                  <td className="tz-num">{s.statistics?.hosts_alive ?? '-'}</td>
                  <td className="tz-num">{s.statistics?.open_ports ?? '-'}</td>
                  <td>
                    <RelTime value={s.created_at} seconds />
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <DeleteScanButton
                      compact
                      name={s.target}
                      status={s.status}
                      onDelete={() => networkDiscoveryApi.delete(s.scan_id)}
                      invalidate={[LIST_KEY]}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
