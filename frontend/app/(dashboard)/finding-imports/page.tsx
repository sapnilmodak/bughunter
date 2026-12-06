'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { AlertTriangle, FileInput, RefreshCw, Trash2, Upload } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import {
  Card,
  DropZone,
  EmptyBlock,
  Field,
  Notice,
  Points,
  RelTime,
  Tag,
  UploadLayout,
  UploadProgress,
  WhatItChecks,
} from '@/components/features/scanner/ScannerKit';
import { SkeletonRows } from '@/components/features/scans/TriageKit';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import { NeonButton } from '@/components/ui/NeonButton';
import {
  DEFAULT_PROJECT,
  findingImportsApi,
  importErrorMessage,
  INGESTION_POLL_MS,
  isIngesting,
  MAX_IMPORT_BYTES,
  MAX_PROJECT_LENGTH,
  type FindingImport,
} from '@/lib/api/findingImports';
import { storedTenant } from '@/lib/api/tenant';
import { useUIStore } from '@/lib/store/uiStore';
import { DeleteImportDialog, importKeys, ImportStatusTag, IngestionTag, Pager, SeverityTally } from './shared';

const PAGE_SIZE = 20;
const HEADERS = ['Report', 'Project', 'Tool / format', 'Status', 'Findings', 'Severity', 'Intelligence Core', 'Imported', 'Actions'];

export default function FindingImportsPage() {
  return (
    <TenantGate>
      <FindingImportsView />
    </TenantGate>
  );
}

function FindingImportsView() {
  // TenantGate stores the selection before rendering and remounts this view when it changes.
  const [workspaceId] = useState(storedTenant);
  const [offset, setOffset] = useState(0);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Analysis', 'Report import']}
        title="Import Security Reports"
        icon={FileInput}
        subtitle="Upload a report from a third-party security tool. Its findings are listed here and fed into the Intelligence Core."
      />
      <UploadSection workspaceId={workspaceId} onImported={() => setOffset(0)} />
      <History workspaceId={workspaceId} offset={offset} onOffset={setOffset} />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* upload                                                              */
/* ------------------------------------------------------------------ */

function UploadSection({ workspaceId, onImported }: { workspaceId: string; onImported: () => void }) {
  const router = useRouter();
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState('auto');
  const [project, setProject] = useState('');
  const [progress, setProgress] = useState(0);

  const formats = useQuery({
    queryKey: importKeys.formats(workspaceId),
    queryFn: () => findingImportsApi.formats(workspaceId),
    staleTime: 5 * 60_000,
  });

  const upload = useMutation({
    mutationFn: ({ file: report, ...options }: { file: File; format: string; project: string }) =>
      findingImportsApi.upload(workspaceId, report, options, setProgress),
    onMutate: () => setProgress(0),
    // Also on failure: a duplicate (409) or a dropped connection can mean the report is already there.
    onSettled: () => {
      onImported();
      queryClient.invalidateQueries({ queryKey: importKeys.list(workspaceId) });
    },
  });
  const busy = upload.isPending;

  const tooLarge = file !== null && file.size > MAX_IMPORT_BYTES;
  const emptyFile = file !== null && file.size === 0;
  const canUpload = file !== null && !tooLarge && !emptyFile && !busy;

  const extensions = Array.from(
    new Set(
      (formats.data ?? [])
        .filter((f) => format === 'auto' || f.format_id === format)
        .flatMap((f) => f.extensions)
    )
  );

  const submit = () => {
    if (!canUpload || !file) return;
    // Passed to mutate() so that navigation is skipped if the user has left this view.
    upload.mutate(
      { file, format, project },
      {
        onSuccess: (created) => {
          addToast(
            created.status === 'failed' ? 'Report stored, but the import failed' : `Imported ${created.finding_count} finding(s)`,
            created.status === 'failed' ? 'error' : 'success'
          );
          router.push(`/finding-imports/${encodeURIComponent(created.import_id)}`);
        },
      }
    );
  };

  return (
    <UploadLayout
      main={
        <Card title="Report file" sub="One report per upload, up to 50 MB.">
          <div className="sk-form">
            <Field
              label="Project"
              hint={`Use the same name when you re-import the same codebase so findings merge. Left empty, it is "${DEFAULT_PROJECT}".`}
            >
              <input
                type="text"
                value={project}
                maxLength={MAX_PROJECT_LENGTH}
                placeholder={DEFAULT_PROJECT}
                disabled={busy}
                onChange={(e) => {
                  setProject(e.target.value);
                  upload.reset();
                }}
              />
            </Field>
            <Field label="Report format" hint="Auto detect works for most reports. Pick a format if detection fails.">
              <select
                value={format}
                disabled={busy}
                onChange={(e) => {
                  setFormat(e.target.value);
                  upload.reset();
                }}
              >
                <option value="auto">Auto detect</option>
                {(formats.data ?? []).map((f) => (
                  <option key={f.format_id} value={f.format_id}>
                    {f.label}
                  </option>
                ))}
              </select>
            </Field>
            {formats.isError && (
              <Notice>
                The list of formats could not be loaded: {importErrorMessage(formats.error, 'unknown error')}. Auto detect is still
                available.{' '}
                <button type="button" className="sk-link" onClick={() => void formats.refetch()}>
                  Try again
                </button>
              </Notice>
            )}

            <DropZone
              file={file}
              onFile={(next) => {
                setFile(next);
                upload.reset();
              }}
              accept={extensions.length ? extensions.join(',') : undefined}
              icon={FileInput}
              prompt="Drag and drop a security report here"
              maxHint="50 MB maximum"
              formats={extensions}
              disabled={busy}
            />

            {tooLarge && (
              <Notice tone="red">
                This file is {(file.size / 1024 / 1024).toFixed(1)} MB. The limit is 50 MB. Choose a smaller report.
              </Notice>
            )}
            {emptyFile && <Notice tone="red">This file is empty.</Notice>}
            {upload.isError && (
              <div className="tz-note" data-tone="red" role="alert" style={{ overflowWrap: 'anywhere' }}>
                {importErrorMessage(upload.error, 'The report could not be imported.')}
              </div>
            )}

            {busy && progress < 100 && <UploadProgress value={progress} />}
            {busy && progress >= 100 && <Notice tone="accent">Upload finished. Reading the report...</Notice>}

            <div className="sk-actions">
              <NeonButton onClick={submit} disabled={!canUpload} isLoading={busy}>
                <Upload className="w-4 h-4 mr-2" />
                {busy ? 'Importing...' : 'Import report'}
              </NeonButton>
            </div>
          </div>
        </Card>
      }
      aside={
        <WhatItChecks title="How import works">
          <Points
            items={[
              'The report is read on the server and its findings are listed with their severity, target and evidence.',
              'Rows that cannot be read are counted as skipped and explained in the import warnings.',
              'Findings are fed into the Intelligence Core of the selected workspace in the background. A failed run can be retried.',
              'A file identical to one already imported in the same project is rejected.',
            ]}
          />
        </WhatItChecks>
      }
    />
  );
}

/* ------------------------------------------------------------------ */
/* history                                                             */
/* ------------------------------------------------------------------ */

function History({ workspaceId, offset, onOffset }: { workspaceId: string; offset: number; onOffset: (n: number) => void }) {
  const [pending, setPending] = useState<FindingImport | null>(null);
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: [...importKeys.list(workspaceId), offset],
    queryFn: () => findingImportsApi.list(workspaceId, { limit: PAGE_SIZE, offset }),
    placeholderData: (previous) => previous,
    refetchInterval: (query) => (query.state.data?.items.some(isIngesting) ? INGESTION_POLL_MS : false),
  });
  const rows = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <section className="tz-card" aria-label="Import history" aria-busy={isFetching}>
      <header className="tz-card-head">
        <h2 className="tz-card-title">Import history</h2>
        <button type="button" className="tz-btn" onClick={() => void refetch()} disabled={isFetching}>
          <RefreshCw aria-hidden /> Refresh
        </button>
      </header>

      {isError && data && <Notice>Could not refresh the list: {importErrorMessage(error, 'unknown error')}</Notice>}

      {isError && !data ? (
        <div role="alert">
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load imports" text={importErrorMessage(error, 'The import history could not be loaded.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw aria-hidden /> Try again
            </button>
          </EmptyBlock>
        </div>
      ) : !isLoading && rows.length === 0 ? (
        <EmptyBlock
          icon={FileInput}
          title={offset > 0 ? 'Nothing on this page' : 'No imports yet'}
          text={offset > 0 ? 'The list changed while you were browsing it.' : 'Reports you import into this workspace appear here.'}
        >
          {offset > 0 && (
            <button type="button" className="tz-btn" onClick={() => onOffset(0)}>
              Go to the first page
            </button>
          )}
        </EmptyBlock>
      ) : (
        <>
          <div className="tz-scroll">
            <table className="tz-table sk-table" style={{ ['--sk-min' as string]: '1080px' }} aria-label="Imported reports">
              <thead>
                <tr>
                  {HEADERS.map((h) => (
                    <th key={h} scope="col">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={5} cols={HEADERS.length} />
              ) : (
                <tbody>
                  {rows.map((row) => (
                    <tr key={row.import_id}>
                      <td>
                        <Link
                          href={`/finding-imports/${encodeURIComponent(row.import_id)}`}
                          className="sk-name tz-mono"
                          title={row.filename}
                        >
                          {row.filename}
                        </Link>
                        {row.created_by && <span className="tz-cell-sub">by {row.created_by}</span>}
                      </td>
                      <td>
                        <span className="sk-wrap">{row.project}</span>
                      </td>
                      <td>
                        <span className="sk-wrap">{row.tool || '-'}</span>
                        <span className="tz-cell-sub">{row.format_id}</span>
                      </td>
                      <td>
                        <ImportStatusTag status={row.status} />
                        {row.warnings.length > 0 && <span className="tz-cell-sub">{row.warnings.length} warning(s)</span>}
                      </td>
                      <td>
                        {row.finding_count.toLocaleString()}
                        {row.skipped_count > 0 && (
                          <span className="tz-cell-sub">
                            <Tag tone="amber">{row.skipped_count.toLocaleString()} skipped</Tag>
                          </span>
                        )}
                      </td>
                      <td>
                        <SeverityTally counts={row.severity_counts} />
                      </td>
                      <td>
                        <IngestionTag record={row} />
                      </td>
                      <td>
                        <RelTime value={row.created_at} />
                      </td>
                      <td>
                        <button type="button" className="tz-btn" aria-label={`Delete import ${row.filename}`} onClick={() => setPending(row)}>
                          <Trash2 aria-hidden /> Delete
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </table>
          </div>
          {!isLoading && <Pager offset={offset} limit={PAGE_SIZE} total={total} noun="import" onOffset={onOffset} />}
        </>
      )}

      <DeleteImportDialog
        workspaceId={workspaceId}
        target={pending}
        onClose={() => setPending(null)}
        onDeleted={() => {
          if (rows.length === 1 && offset > 0) onOffset(Math.max(0, offset - PAGE_SIZE));
        }}
      />
    </section>
  );
}
