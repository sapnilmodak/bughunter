'use client';

import { ReactNode, useEffect, useRef } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import { ConfirmDialog } from '@/components/admin/AdminKit';
import { Tag } from '@/components/features/scanner/ScannerKit';
import {
  findingImportsApi,
  IMPORT_SEVERITIES,
  importErrorMessage,
  type FindingImport,
  type ImportStatus,
  type SeverityTotals,
} from '@/lib/api/findingImports';
import { useUIStore } from '@/lib/store/uiStore';

/** Pieces shared by the report import list and detail pages. */

export const importKeys = {
  all: (ws: string) => ['finding-imports', ws] as const,
  formats: (ws: string) => ['finding-imports', ws, 'formats'] as const,
  list: (ws: string) => ['finding-imports', ws, 'list'] as const,
  detail: (ws: string, id: string) => ['finding-imports', ws, 'detail', id] as const,
  findings: (ws: string, id: string) => ['finding-imports', ws, 'findings', id] as const,
};

type TagTone = 'green' | 'amber' | 'red' | 'accent' | undefined;

const STATUS_TONE: Record<ImportStatus, TagTone> = {
  completed: 'green',
  partial: 'amber',
  failed: 'red',
  unknown: undefined,
};

export function ImportStatusTag({ status }: { status: ImportStatus }) {
  return <Tag tone={STATUS_TONE[status]}>{status}</Tag>;
}

export function IngestionTag({ record }: { record: FindingImport }) {
  const run = record.ingestion;
  if (!run) return <Tag>not ingested</Tag>;
  const status = run.status.toLowerCase();
  const errors = run.errors.length;
  const tone: TagTone =
    status === 'failed' ? 'red' : status === 'running' ? 'accent' : errors || status.includes('partial') ? 'amber' : status === 'completed' ? 'green' : undefined;
  return (
    <Tag tone={tone}>
      {run.status.replace(/_/g, ' ')}
      {errors ? ` - ${errors} error(s)` : ''}
    </Tag>
  );
}

/** Non-zero severity counts, including "unknown". */
export function SeverityTally({ counts }: { counts: SeverityTotals }) {
  const present = IMPORT_SEVERITIES.filter((s) => counts[s] > 0);
  if (present.length === 0) return <span className="tz-muted">none</span>;
  return (
    <span className="sk-sev-btns">
      {present.map((s) => (
        <span key={s} className="tz-sev" data-sev={s}>
          {counts[s].toLocaleString()} {s}
        </span>
      ))}
    </span>
  );
}

export function Pager({
  offset,
  limit,
  total,
  noun,
  onOffset,
}: {
  offset: number;
  limit: number;
  total: number;
  noun: string;
  onOffset: (next: number) => void;
}) {
  const from = total === 0 || offset >= total ? 0 : offset + 1;
  const to = from === 0 ? 0 : Math.min(offset + limit, total);
  return (
    <div className="tz-foot">
      <span aria-live="polite">
        Showing <b>{from}</b>-<b>{to}</b> of <b>{total}</b> {noun}(s)
      </span>
      <span className="tz-pager">
        <button type="button" className="tz-btn" disabled={offset <= 0} onClick={() => onOffset(Math.max(0, offset - limit))}>
          <ChevronLeft aria-hidden /> Previous
        </button>
        <button type="button" className="tz-btn" disabled={offset + limit >= total} onClick={() => onOffset(offset + limit)}>
          Next <ChevronRight aria-hidden />
        </button>
      </span>
    </div>
  );
}

/** Moves keyboard focus into the dialog when it opens and returns it to the trigger on close. */
function DialogBody({ children }: { children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    ref.current?.focus();
    return () => previous?.focus?.();
  }, []);
  return (
    <div ref={ref} tabIndex={-1}>
      {children}
    </div>
  );
}

export function DeleteImportDialog({
  workspaceId,
  target,
  onClose,
  onDeleted,
}: {
  workspaceId: string;
  target: FindingImport | null;
  onClose: () => void;
  onDeleted: () => void;
}) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const remove = useMutation({
    mutationFn: (importId: string) => findingImportsApi.remove(workspaceId, importId),
    onSuccess: () => {
      addToast('Import deleted', 'success');
      queryClient.invalidateQueries({ queryKey: importKeys.list(workspaceId) });
      onClose();
      onDeleted();
    },
    onError: (error) => addToast(importErrorMessage(error, 'Could not delete the import'), 'error'),
  });

  return (
    <ConfirmDialog
      open={target !== null}
      title="Delete this import?"
      confirmLabel={remove.isPending ? 'Deleting...' : 'Delete import'}
      tone="danger"
      busy={remove.isPending}
      onCancel={() => {
        if (!remove.isPending) onClose();
      }}
      onConfirm={() => {
        if (target) remove.mutate(target.import_id);
      }}
    >
      <DialogBody>
        <p style={{ overflowWrap: 'anywhere' }}>
          This removes the uploaded report <b>{target?.filename}</b> and its imported rows. It cannot be undone.
        </p>
        <p className="tz-muted" style={{ marginTop: 8 }}>
          Findings that were already merged into the Intelligence Core stay there. Deleting this import does not remove them.
        </p>
      </DialogBody>
    </ConfirmDialog>
  );
}
