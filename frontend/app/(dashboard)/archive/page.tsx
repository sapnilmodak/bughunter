'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { archiveApi, Archive } from '@/lib/api/archive';
import { Archive as ArchiveIcon, Package, RefreshCw, RotateCcw } from 'lucide-react';
import { EmptyBlock, RelTime, SkeletonRows, StripCell } from '@/components/features/scans/TriageKit';
import { SearchBox, fmtBytes } from '../_ops/ops';

export default function ArchivePage() {
  const queryClient = useQueryClient();
  const [q, setQ] = useState('');

  const { data: archives, isLoading, isError, refetch } = useQuery({
    queryKey: ['archives'],
    queryFn: () => archiveApi.list(),
  });

  const restoreMutation = useMutation({
    mutationFn: (archiveId: string) => archiveApi.restore(archiveId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['archives'] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const all: Archive[] = archives || [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((a) => `${a.archive_id} ${a.scan_id}`.toLowerCase().includes(needle));
  }, [all, q]);
  const totalSize = all.reduce((n, a) => n + (Number(a.size) || 0), 0);
  const latest = all.reduce((m, a) => Math.max(m, Number(a.archived_at) || 0), 0);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Archives']} title="Archives" icon={ArchiveIcon} subtitle="View and restore archived scans" />

      <div className="tz-strip" aria-label="Archive summary">
        <StripCell label="Archives" sub="Stored scan bundles">{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="Total size" sub="On archive storage">{isLoading ? '-' : fmtBytes(totalSize)}</StripCell>
        <StripCell label="Most recent" sub="Last archived scan" small>
          {latest ? <RelTime value={latest} seconds /> : '-'}
        </StripCell>
      </div>

      <section className="tz-card" aria-label="Archives">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Filter by archive or scan ID..." label="Filter archives" />
          <span className="tz-spacer" />
          <button type="button" className="tz-btn" onClick={() => void refetch()}>
            <RefreshCw /> Refresh
          </button>
        </div>
        {isError ? (
          <EmptyBlock icon={ArchiveIcon} tone="red" title="Unable to load archives" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock
            icon={ArchiveIcon}
            title={all.length === 0 ? 'No archives' : 'No archives match'}
            text={all.length === 0 ? 'Scans you archive appear here and can be restored at any time.' : 'Try a different archive or scan ID.'}
          />
        ) : (
          <>
            <div className="tz-scroll">
              <table className="tz-table ops-table">
                <thead>
                  <tr>
                    <th>Archive</th>
                    <th>Scan ID</th>
                    <th className="tz-num">Size</th>
                    <th>Archived</th>
                    <th className="tz-col-act" style={{ width: 120 }}>
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                {isLoading ? (
                  <SkeletonRows rows={6} cols={5} />
                ) : (
                  <tbody>
                    {rows.map((archive) => (
                      <tr key={archive.archive_id || archive.scan_id}>
                        <td>
                          <span className="ops-ico-cell">
                            <span className="ops-fileico" data-tone="amber">
                              <Package />
                            </span>
                            <code className="tz-mono" title={archive.archive_id}>
                              {archive.archive_id.substring(0, 8)}...
                            </code>
                          </span>
                        </td>
                        <td>
                          <code className="tz-mono tz-muted">{archive.scan_id}</code>
                        </td>
                        <td className="tz-num">{(archive.size / 1024 / 1024).toFixed(2)} MB</td>
                        <td>
                          <RelTime value={archive.archived_at} seconds />
                        </td>
                        <td className="tz-col-act">
                          <button
                            type="button"
                            className="tz-btn"
                            onClick={() => {
                              if (confirm('Are you sure you want to restore this archive?')) {
                                restoreMutation.mutate(archive.archive_id);
                              }
                            }}
                            disabled={restoreMutation.isPending}
                          >
                            <RotateCcw /> Restore
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                )}
              </table>
            </div>
            <div className="tz-foot">
              <span>
                <b>{rows.length}</b> of <b>{all.length}</b> archive(s)
              </span>
              {restoreMutation.isError && <span style={{ color: 'var(--red)' }}>Restore failed. Try again.</span>}
            </div>
          </>
        )}
      </section>
    </div>
  );
}
