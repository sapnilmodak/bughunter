'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { backupApi, Backup } from '@/lib/api/backup';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Database, Plus, Download, HardDriveDownload, RotateCcw } from 'lucide-react';
import { errorText, isPlatformAdmin } from '@/lib/admin/areaLogic';
import { useAuthStore } from '@/lib/store/authStore';
import { formatDate } from '@/lib/utils/formatters';
import {
  Avatar, Banner, Btn, Cell, Dot, Drawer, ErrorBlock, Field, LoadingBlock, Rel, RowMenu, SearchBox, Strip, TableFoot,
} from '@/components/admin/AdminKit';

const mb = (bytes: number) => `${((bytes || 0) / 1024 / 1024).toFixed(2)} MB`;

export default function BackupPage() {
  const queryClient = useQueryClient();
  const [query, setQuery] = useState('');
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<string | null>(null);
  const [restoreTarget, setRestoreTarget] = useState<Backup | null>(null);
  const [typed, setTyped] = useState('');
  const [restoreNote, setRestoreNote] = useState<{ tone: 'green' | 'red'; text: string } | null>(null);
  const me = useAuthStore((s) => s.user);
  // settings:update is held by administrators only.
  const canRestore = isPlatformAdmin(me) || Boolean(me?.permissions?.includes('settings:update'));

  const restoreMutation = useMutation({
    mutationFn: (backupId: string) => backupApi.restore(backupId),
    onSuccess: (res) => {
      setRestoreNote({ tone: 'green', text: res.message });
      setRestoreTarget(null);
      queryClient.invalidateQueries();
    },
    onError: (e) => {
      setRestoreNote({ tone: 'red', text: errorText(e, 'Restore failed') });
      setRestoreTarget(null);
    },
  });

  const { data: backups, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['backups'],
    queryFn: () => backupApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: () => backupApi.create(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['backups'] });
    },
  });

  const downloadBackup = async (backupId: string, filename: string) => {
    try {
      setDownloading(backupId);
      setDownloadError(null);
      const blob = await backupApi.download(backupId);
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename || backupId;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch (error) {
      setDownloadError(errorText(error, 'Failed to download the backup. Try again.'));
    } finally {
      setDownloading(null);
    }
  };

  const rows = useMemo(() => [...(backups ?? [])].sort((a, b) => (b.created_at || 0) - (a.created_at || 0)), [backups]);
  const stats = useMemo(() => {
    const total = rows.reduce((n, b) => n + (b.size || 0), 0);
    return { total, avg: rows.length ? total / rows.length : 0, latest: rows[0] };
  }, [rows]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? rows.filter((b) => b.filename.toLowerCase().includes(q) || b.backup_id.toLowerCase().includes(q)) : rows;
  }, [rows, query]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Backups']}
        title="Backups"
        icon={Database}
        subtitle="Create and manage database backups"
        actions={
          <Btn tone="primary" icon={Plus} onClick={() => createMutation.mutate()} disabled={createMutation.isPending}>
            {createMutation.isPending ? 'Creating...' : 'Create Backup'}
          </Btn>
        }
      />

      {createMutation.isPending && <Banner tone="accent">Creating a database backup. This can take a minute for large databases.</Banner>}
      {createMutation.isError && <Banner tone="red">{errorText(createMutation.error, 'Backup failed')}</Banner>}
      {restoreMutation.isPending && <Banner tone="amber">Restoring the database. Do not close this page.</Banner>}
      {restoreNote && <Banner tone={restoreNote.tone} onDismiss={() => setRestoreNote(null)}>{restoreNote.text}</Banner>}
      {downloadError && <Banner tone="red" onDismiss={() => setDownloadError(null)}>{downloadError}</Banner>}

      {isLoading ? (
        <LoadingBlock cells={4} rows={5} cols={4} />
      ) : isError ? (
        <ErrorBlock title="Could not load backups" error={errorText(error)} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={HardDriveDownload} title="No backups yet" text="Create a backup to capture a restorable copy of the database.">
            <Btn tone="primary" icon={Plus} onClick={() => createMutation.mutate()} disabled={createMutation.isPending}>
              Create Backup
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Backups">{rows.length}</Cell>
            <Cell label="Latest backup" sub={stats.latest ? formatDate(stats.latest.created_at * 1000) : undefined}>
              <Rel value={stats.latest?.created_at} />
            </Cell>
            <Cell label="Total size">{mb(stats.total)}</Cell>
            <Cell label="Average size">{mb(stats.avg)}</Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search by filename or ID" />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '720px' }}>
                <thead>
                  <tr>
                    <th>Backup</th>
                    <th>Status</th>
                    <th className="tz-num">Size</th>
                    <th>Created</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((backup: Backup) => (
                    <tr key={backup.backup_id}>
                      <td>
                        <div className="adm-ident">
                          <Avatar name={backup.filename} square icon={Database} />
                          <div>
                            <span className="tz-cell-title" style={{ maxWidth: 360 }} title={backup.filename}>{backup.filename}</span>
                            <span className="tz-cell-sub tz-mono" title={backup.backup_id}>{backup.backup_id}</span>
                          </div>
                        </div>
                      </td>
                      <td><Dot tone="green">Completed</Dot></td>
                      <td className="tz-num">{mb(backup.size)}</td>
                      <td>
                        <span title={formatDate(backup.created_at * 1000)}><Rel value={backup.created_at} /></span>
                      </td>
                      <td className="tz-col-act">
                        <RowMenu
                          label={`Actions for ${backup.filename}`}
                          items={[
                            { label: downloading === backup.backup_id ? 'Downloading...' : 'Download', icon: Download, disabled: downloading === backup.backup_id, onClick: () => downloadBackup(backup.backup_id, backup.filename) },
                            { label: canRestore ? 'Restore...' : 'Restore (needs settings:update)', icon: RotateCcw, tone: 'danger', disabled: !canRestore || restoreMutation.isPending, onClick: () => { setTyped(''); setRestoreNote(null); setRestoreTarget(backup); } },
                          ]}
                        />
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={5}>
                        <EmptyBlock icon={Database} title="No matching backups" text="Adjust the search." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="backups" />
          </div>
        </>
      )}

      <Drawer
        open={Boolean(restoreTarget)}
        onClose={() => !restoreMutation.isPending && setRestoreTarget(null)}
        title="Restore database"
        subtitle={restoreTarget?.filename}
        footer={
          <>
            <Btn onClick={() => setRestoreTarget(null)} disabled={restoreMutation.isPending}>Cancel</Btn>
            <Btn
              tone="danger"
              icon={RotateCcw}
              loading={restoreMutation.isPending}
              disabled={!restoreTarget || typed !== restoreTarget.backup_id}
              onClick={() => restoreTarget && restoreMutation.mutate(restoreTarget.backup_id)}
            >
              Restore database
            </Btn>
          </>
        }
      >
        {restoreTarget && (
          <div style={{ display: 'grid', gap: 14 }}>
            <Banner tone="red">
              This overwrites the live database with the copy from {formatDate(restoreTarget.created_at * 1000)}. Everything recorded after
              that is lost, for every user. The server first saves the current state as a new backup, then applies this one in a single
              transaction. Restart the API afterwards.
            </Banner>
            <Field label="Type the backup ID to confirm" hint={restoreTarget.backup_id} required>
              <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
            </Field>
          </div>
        )}
      </Drawer>
    </div>
  );
}
