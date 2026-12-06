'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState, useRef } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { filesApi, FileMetadata } from '@/lib/api/files';
import { NeonButton } from '@/components/ui/NeonButton';
import { File as FileIcon, FileArchive, FileCode, FileImage, FileText, Upload, Download, Eye, Trash2, AlertTriangle, RefreshCw, SearchX, FileSpreadsheet } from 'lucide-react';
import { EmptyBlock, RelTime, SkeletonRows, StripCell } from '@/components/features/scans/TriageKit';
import { Chip, RowMenu, SearchBox, fmtBytes } from '../_ops/ops';
import { FileDrawer, SharedWithMe, saveBlob } from '@/components/features/files/FileDrawer';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { errorText } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';

function kindOf(file: FileMetadata): { kind: string; Icon: React.ComponentType<{ className?: string }>; tone: string } {
  const t = (file.content_type || '').toLowerCase();
  const n = (file.original_filename || '').toLowerCase();
  if (t.startsWith('image/')) return { kind: 'Images', Icon: FileImage, tone: 'blue' };
  if (t.includes('zip') || t.includes('tar') || t.includes('gzip') || /\.(zip|tar|gz|tgz|7z|rar)$/.test(n)) return { kind: 'Archives', Icon: FileArchive, tone: 'amber' };
  if (t.includes('csv') || t.includes('spreadsheet') || t.includes('excel') || /\.(csv|xlsx?)$/.test(n)) return { kind: 'Data', Icon: FileSpreadsheet, tone: 'green' };
  if (t.includes('json') || t.includes('xml') || t.includes('javascript') || t.includes('yaml') || /\.(json|xml|ya?ml|py|js|ts|sh)$/.test(n)) return { kind: 'Data', Icon: FileCode, tone: 'green' };
  if (t.includes('pdf') || t.startsWith('text/') || t.includes('word')) return { kind: 'Documents', Icon: FileText, tone: 'red' };
  return { kind: 'Other', Icon: FileIcon, tone: '' };
}

export default function FilesPage() {
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [q, setQ] = useState('');
  const [kind, setKind] = useState('');
  const [dragging, setDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [selected, setSelected] = useState<FileMetadata | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<FileMetadata | null>(null);

  const { data: files, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['files'],
    queryFn: () => filesApi.list(),
  });

  const uploadMutation = useMutation({
    mutationFn: (file: File) => filesApi.upload(file, setUploadProgress),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['files'] });
      setUploadProgress(0);
    },
    onError: () => setUploadProgress(0),
  });

  const deleteMutation = useMutation({
    mutationFn: (fileId: string) => filesApi.delete(fileId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['files'] });
      setDeleteTarget(null);
    },
    onError: (e) => {
      setDeleteTarget(null);
      addToast(errorText(e, 'Could not delete the file'), 'error');
    },
  });

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      uploadMutation.mutate(file);
    }
  };

  const downloadFile = (fileId: string, filename: string) =>
    saveBlob(fileId, filename).catch((e) => addToast(errorText(e, 'Download failed'), 'error'));

  const all: FileMetadata[] = useMemo(() => files || [], [files]);
  const kinds = useMemo(() => {
    const m = new Map<string, number>();
    all.forEach((f) => m.set(kindOf(f).kind, (m.get(kindOf(f).kind) || 0) + 1));
    return Array.from(m.entries());
  }, [all]);
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return all.filter(
      (f) =>
        (!kind || kindOf(f).kind === kind) &&
        (!needle || `${f.original_filename} ${f.content_type}`.toLowerCase().includes(needle))
    );
  }, [all, q, kind]);
  const totalSize = all.reduce((n, f) => n + (Number(f.size) || 0), 0);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Files']} title="Files" icon={FileIcon} subtitle="Manage uploaded files" actions={<><input
            type="file"
            onChange={handleFileUpload}
            className="hidden"
            ref={fileInputRef}
            disabled={uploadMutation.isPending}
          />
<NeonButton
            type="button"
            disabled={uploadMutation.isPending}
            onClick={() => fileInputRef.current?.click()}
          >
            <Upload className="w-4 h-4 mr-2" />
            {uploadMutation.isPending ? `Uploading... ${uploadProgress}%` : 'Upload File'}
          </NeonButton></>} />

      <div className="tz-strip" aria-label="File summary">
        <StripCell label="Files" sub="Uploaded">{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="Storage used" sub="Across all files">{isLoading ? '-' : fmtBytes(totalSize)}</StripCell>
        <StripCell label="Largest" sub="Single file">{isLoading || all.length === 0 ? '-' : fmtBytes(Math.max(...all.map((f) => Number(f.size) || 0)))}</StripCell>
      </div>

      <div
        className="ops-dropzone"
        data-active={dragging}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const file = e.dataTransfer.files?.[0];
          if (file && !uploadMutation.isPending) uploadMutation.mutate(file);
        }}
      >
        <span className="ops-fileico" data-tone="accent"><Upload /></span>
        <div style={{ flex: 1, minWidth: 180 }}>
          <div style={{ fontSize: 13, fontWeight: 500, color: 'rgb(var(--c-text))' }}>
            {uploadMutation.isPending ? `Uploading... ${uploadProgress}%` : 'Drop a file here to upload'}
          </div>
          <div className="tz-muted" style={{ fontSize: 12 }}>or use the Upload File button above.</div>
          {uploadProgress > 0 && uploadProgress < 100 && (
            <div className="ops-progress" role="progressbar" aria-valuenow={uploadProgress} aria-valuemin={0} aria-valuemax={100} style={{ marginTop: 8 }}>
              <i style={{ width: `${uploadProgress}%` }} />
            </div>
          )}
          {uploadMutation.isError && <div style={{ fontSize: 12, color: 'var(--red)', marginTop: 6 }}>{errorText(uploadMutation.error, 'Upload failed. Try again.')}</div>}
        </div>
      </div>

      <section className="tz-card" aria-label="Files">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search files..." label="Search files" />
          {kinds.length > 1 && (
            <span className="tz-group" role="group" aria-label="File type">
              <Chip active={!kind} onClick={() => setKind('')} count={all.length}>All</Chip>
              {kinds.map(([k, n]) => (
                <Chip key={k} active={kind === k} onClick={() => setKind(kind === k ? '' : k)} count={n}>{k}</Chip>
              ))}
            </span>
          )}
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load files" text={errorText(error, 'The API did not respond. Check the connection and try again.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q || kind ? SearchX : FileIcon} title={all.length === 0 ? 'No files uploaded' : 'No files match'} text={all.length === 0 ? 'Upload files to share them with scans and reports.' : 'Try a different search or type.'}>
            {all.length === 0 && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={() => fileInputRef.current?.click()}>
                <Upload /> Upload File
              </button>
            )}
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th className="tz-num">Size</th>
                  <th>Uploaded</th>
                  <th className="tz-col-act" style={{ width: 84 }}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={7} cols={5} />
              ) : (
                <tbody>
                  {rows.map((file) => {
                    const { Icon, tone } = kindOf(file);
                    return (
                      <tr key={file.file_id} className="tz-row" onClick={() => setSelected(file)}>
                        <td>
                          <span className="ops-ico-cell">
                            <span className="ops-fileico" data-tone={tone}><Icon /></span>
                            <span className="tz-cell-title" style={{ maxWidth: 380 }} title={file.original_filename}>{file.original_filename}</span>
                          </span>
                        </td>
                        <td><span className="tz-mono tz-muted">{file.content_type}</span></td>
                        <td className="tz-num">{fmtBytes(file.size)}</td>
                        <td><RelTime value={file.created_at} seconds /></td>
                        <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                          <span className="ops-sticky-actions">
                            <button
                              type="button"
                              className="tz-icon-btn"
                              aria-label={`Download ${file.original_filename}`}
                              title="Download"
                              onClick={() => downloadFile(file.file_id, file.original_filename)}
                            >
                              <Download />
                            </button>
                            <RowMenu
                              label={`Actions for ${file.original_filename}`}
                              items={[
                                { label: 'Preview, versions, sharing', icon: Eye, onClick: () => setSelected(file) },
                                { label: 'Delete', icon: Trash2, danger: true, onClick: () => setDeleteTarget(file) },
                              ]}
                            />
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <SharedWithMe />

      <FileDrawer key={selected?.file_id ?? 'none'} file={selected} onClose={() => setSelected(null)} />
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete file"
        confirmLabel="Delete file"
        busy={deleteMutation.isPending}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => deleteTarget && deleteMutation.mutate(deleteTarget.file_id)}
      >
        Delete <b>{deleteTarget?.original_filename}</b>? This cannot be undone.
      </ConfirmDialog>
    </div>
  );
}
