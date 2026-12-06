'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, History, Share2 } from 'lucide-react';
import { FileMetadata, filesApi } from '@/lib/api/files';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText, safePreview } from '@/lib/admin/areaLogic';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import {
  Banner, Btn, ConfirmDialog, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Panel, Rel, Tag,
} from '@/components/admin/AdminKit';

type Tab = 'preview' | 'versions' | 'sharing';

export async function saveBlob(fileId: string, filename: string) {
  const blob = await filesApi.download(fileId);
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

function Preview({ fileId }: { fileId: string }) {
  const q = useQuery({ queryKey: ['files', fileId, 'preview'], queryFn: () => filesApi.preview(fileId), retry: false });
  if (q.isLoading) return <LoadingBlock cells={0} rows={4} cols={1} />;
  if (q.isError) return <ErrorBlock title="Preview unavailable" error={errorText(q.error)} onRetry={() => q.refetch()} />;
  const view = safePreview(q.data);
  if (view.kind === 'image') {
    // Data URL built from checked base64: a PNG thumbnail made by the server.
    // eslint-disable-next-line @next/next/no-img-element
    return <img src={view.src} alt="File thumbnail" style={{ maxWidth: '100%' }} />;
  }
  if (view.kind === 'text') {
    return (
      <>
        <p className="tz-muted" style={{ fontSize: 12 }}>First 50 lines, shown as plain text.</p>
        <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', maxHeight: 420, overflow: 'auto', fontSize: 12 }}>{view.text}</pre>
      </>
    );
  }
  return <EmptyBlock icon={History} title="No preview" text={view.reason} />;
}

function Versions({ fileId }: { fileId: string }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [pending, setPending] = useState<number | null>(null);
  const [failure, setFailure] = useState('');
  const q = useQuery({ queryKey: ['files', fileId, 'versions'], queryFn: () => filesApi.getVersions(fileId), retry: false });
  const restore = useMutation({
    mutationFn: (version: number) => filesApi.restoreVersion(fileId, version),
    onSuccess: (res) => {
      setPending(null);
      addToast(res.message, 'success');
      queryClient.invalidateQueries({ queryKey: ['files'] });
    },
    onError: (e) => {
      setPending(null);
      setFailure(errorText(e, 'Restore failed'));
    },
  });

  if (q.isLoading) return <LoadingBlock cells={0} rows={3} cols={3} />;
  if (q.isError) return <ErrorBlock title="Could not load versions" error={errorText(q.error)} onRetry={() => q.refetch()} />;
  if (!q.data?.length) return <EmptyBlock icon={History} title="No versions recorded" text="The server holds no version rows for this file." />;
  return (
    <div style={{ display: 'grid', gap: 12 }}>
      {failure && <Banner tone="red" onDismiss={() => setFailure('')}>{failure}</Banner>}
      <div className="adm-tablewrap">
        <table className="tz-table" style={{ ['--min-w' as string]: '440px' }}>
          <thead><tr><th>Version</th><th>SHA-256</th><th>Recorded</th><th /></tr></thead>
          <tbody>
            {q.data.map((v) => (
              <tr key={v.version}>
                <td>v{v.version}</td>
                <td className="tz-mono" title={v.content_hash}>{v.content_hash?.slice(0, 16)}...</td>
                <td><Rel value={v.created_at} /></td>
                <td><Btn onClick={() => setPending(v.version)}>Restore</Btn></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="tz-muted" style={{ fontSize: 12 }}>
        The server records a hash per version but does not keep older content, so it currently refuses restore requests.
      </p>
      <ConfirmDialog
        open={pending !== null}
        title={`Restore version ${pending ?? ''}`}
        confirmLabel="Request restore"
        busy={restore.isPending}
        onCancel={() => setPending(null)}
        onConfirm={() => pending !== null && restore.mutate(pending)}
      >
        Ask the server to replace the current file with version {pending}?
      </ConfirmDialog>
    </div>
  );
}

function Sharing({ fileId }: { fileId: string }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [userId, setUserId] = useState('');
  const [days, setDays] = useState('7');
  const [confirm, setConfirm] = useState(false);
  const [revoking, setRevoking] = useState<string | null>(null);
  const q = useQuery({ queryKey: ['files', fileId, 'shares'], queryFn: () => filesApi.listShares(fileId), retry: false });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['files', fileId, 'shares'] });
  const share = useMutation({
    mutationFn: () =>
      filesApi.share(fileId, {
        shared_with_user_id: userId.trim(),
        permission: 'read',
        expires_in_days: Number(days) > 0 ? Math.floor(Number(days)) : undefined,
      }),
    onSuccess: () => {
      setConfirm(false);
      setUserId('');
      addToast('File shared', 'success');
      refresh();
    },
    onError: (e) => {
      setConfirm(false);
      addToast(errorText(e, 'Could not share the file'), 'error');
    },
  });
  const revoke = useMutation({
    mutationFn: (recipient: string) => filesApi.unshare(fileId, recipient),
    onSuccess: () => {
      setRevoking(null);
      addToast('Access revoked', 'success');
      refresh();
    },
    onError: (e) => {
      setRevoking(null);
      addToast(errorText(e, 'Could not revoke the share'), 'error');
    },
  });

  return (
    <div style={{ display: 'grid', gap: 12 }}>
      <p className="tz-muted" style={{ fontSize: 12 }}>
        A share lets the named user download and preview this file. Only you can change, delete or share it.
      </p>
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={2} cols={3} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load shares" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !q.data?.length ? (
        <EmptyBlock icon={Share2} title="Not shared" text="Nobody else can read this file." />
      ) : (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '420px' }}>
            <thead><tr><th>User ID</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {q.data.map((s, i) => (
                <tr key={`${s.shared_with_user_id}-${i}`}>
                  <td className="tz-mono" style={{ overflowWrap: 'anywhere' }}>{s.shared_with_user_id || '(no user)'}</td>
                  <td>{s.expires_at ? new Date(s.expires_at * 1000).toLocaleString() : 'Never'}</td>
                  <td>{s.shared_with_user_id && <Btn onClick={() => setRevoking(s.shared_with_user_id!)}>Revoke</Btn>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <form onSubmit={(e) => { e.preventDefault(); if (userId.trim()) setConfirm(true); }}>
        <Field label="User ID" required>
          <input value={userId} onChange={(e) => setUserId(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Expires in days" hint="Blank or 0 never expires.">
          <input type="number" min={0} value={days} onChange={(e) => setDays(e.target.value)} />
        </Field>
        <Btn type="submit" tone="primary" icon={Share2} disabled={!userId.trim()}>Share file</Btn>
      </form>
      <ConfirmDialog
        open={confirm}
        tone="primary"
        title="Share file"
        confirmLabel="Share"
        busy={share.isPending}
        onCancel={() => setConfirm(false)}
        onConfirm={() => share.mutate()}
      >
        Let <b>{userId.trim()}</b> download and preview this file
        {Number(days) > 0 ? ` for ${Math.floor(Number(days))} days` : ' with no expiry'}?
      </ConfirmDialog>
      <ConfirmDialog
        open={revoking !== null}
        title="Revoke share"
        confirmLabel="Revoke"
        busy={revoke.isPending}
        onCancel={() => setRevoking(null)}
        onConfirm={() => revoking && revoke.mutate(revoking)}
      >
        Remove <b>{revoking}</b>&apos;s access to this file?
      </ConfirmDialog>
    </div>
  );
}

export function FileDrawer({ file, onClose }: { file: FileMetadata | null; onClose: () => void }) {
  const addToast = useUIStore((s) => s.addToast);
  const [tab, setTab] = useState<Tab>('preview');
  return (
    <Drawer
      open={Boolean(file)}
      onClose={onClose}
      width={600}
      title={file?.original_filename || 'File'}
      subtitle={file?.file_id}
      footer={
        <>
          <Btn icon={Download} onClick={() => file && saveBlob(file.file_id, file.original_filename).catch((e) => addToast(errorText(e, 'Download failed'), 'error'))}>
            Download
          </Btn>
          <Btn onClick={onClose}>Close</Btn>
        </>
      }
    >
      {file && (
        <div style={{ display: 'grid', gap: 14 }}>
          <div className="tz-group"><Tag>{file.content_type || 'unknown type'}</Tag></div>
          <FilterChips<Tab>
            label="File section"
            value={tab}
            onChange={setTab}
            options={[
              { key: 'preview', label: 'Preview' },
              { key: 'versions', label: 'Versions' },
              { key: 'sharing', label: 'Sharing' },
            ]}
          />
          {tab === 'preview' && <Preview fileId={file.file_id} />}
          {tab === 'versions' && <Versions key={file.file_id} fileId={file.file_id} />}
          {tab === 'sharing' && <Sharing key={file.file_id} fileId={file.file_id} />}
        </div>
      )}
    </Drawer>
  );
}

export function SharedWithMe() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [pending, setPending] = useState<string | null>(null);
  const q = useQuery({ queryKey: ['files', 'shared'], queryFn: () => filesApi.getShared(), retry: false });
  const unshare = useMutation({
    mutationFn: (fileId: string) => filesApi.unshare(fileId),
    onSuccess: () => {
      setPending(null);
      addToast('Removed from your shared list', 'success');
      queryClient.invalidateQueries({ queryKey: ['files', 'shared'] });
    },
    onError: (e) => {
      setPending(null);
      addToast(errorText(e, 'Could not remove the share'), 'error');
    },
  });

  return (
    <Panel title="Shared with you" sub="Unexpired shares addressed to your account." flush>
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={2} cols={4} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load shared files" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : !q.data?.length ? (
        <EmptyBlock icon={Share2} title="Nothing shared with you" text="Files other users share with your account are listed here." />
      ) : (
        <div className="adm-tablewrap">
          <table className="tz-table" style={{ ['--min-w' as string]: '560px' }}>
            <thead><tr><th>File</th><th>Permission</th><th>Shared</th><th>Expires</th><th /></tr></thead>
            <tbody>
              {q.data.map((s, i) => (
                <tr key={`${s.file_id}-${i}`}>
                  <td style={{ overflowWrap: 'anywhere' }}><span className="tz-cell-title">{s.original_filename || s.file_id}</span><span className="tz-cell-sub tz-mono">{s.file_id}</span></td>
                  <td><Tag>{s.permission}</Tag></td>
                  <td><Rel value={s.created_at} /></td>
                  <td>{s.expires_at ? new Date(s.expires_at * 1000).toLocaleString() : 'Never'}</td>
                  <td>
                    <div className="tz-group">
                      <Btn icon={Download} onClick={() => saveBlob(s.file_id, s.original_filename || s.file_id).catch((e) => addToast(errorText(e, 'Download failed'), 'error'))}>Download</Btn>
                      <Btn onClick={() => setPending(s.file_id)}>Remove</Btn>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ConfirmDialog
        open={pending !== null}
        title="Remove shared file"
        confirmLabel="Remove"
        busy={unshare.isPending}
        onCancel={() => setPending(null)}
        onConfirm={() => pending && unshare.mutate(pending)}
      >
        Remove every share of this file addressed to you? The file itself is not deleted.
      </ConfirmDialog>
    </Panel>
  );
}
