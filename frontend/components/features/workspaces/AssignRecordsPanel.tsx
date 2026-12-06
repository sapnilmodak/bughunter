'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { NeonButton } from '@/components/ui/NeonButton';
import { tenantAssignmentsApi, type RecordRef, type UnassignedRecord } from '@/lib/api/tenant-assignments';

const TYPE_LABELS: Record<UnassignedRecord['type'], string> = {
  intake: 'SaaS intake',
  ssdlc: 'SSDLC workspace',
  discovery_job: 'Discovery job',
  threat_model: 'Threat model',
  mobile_scan: 'Mobile scan',
  sast_scan: 'SAST scan',
  sca_scan: 'SCA scan',
  secrets_scan: 'Secrets scan',
  container_scan: 'Container scan',
  cspm_scan: 'CSPM scan',
  code_audit: 'Code audit',
  network_discovery: 'Network discovery scan',
  platform_audit: 'Platform audit run',
};

const keyOf = (r: RecordRef) => `${r.type}:${r.id}`;

function errorText(error: unknown, fallback: string): string {
  const e = error as { response?: { data?: { detail?: unknown } }; detail?: unknown; message?: string };
  const detail = e?.response?.data?.detail ?? e?.detail;
  return typeof detail === 'string' && detail ? detail : e?.message || fallback;
}

/**
 * Records created before records belonged to a team workspace. Lists the ones the signed-in user
 * may move into the selected workspace (the server decides) and assigns them. Renders nothing
 * when there are none.
 */
export function AssignRecordsPanel({
  workspaceId,
  workspaceName,
  onAssigned,
}: {
  workspaceId: string;
  workspaceName: string;
  onAssigned: () => void;
}) {
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const queryKey = ['tenant', 'unassigned', workspaceId];
  const pending = useQuery({ queryKey, queryFn: () => tenantAssignmentsApi.list(workspaceId) });

  const assign = useMutation({
    mutationFn: (records: RecordRef[]) => tenantAssignmentsApi.assign(workspaceId, records),
    onSettled: () => {
      setPicked([]);
      queryClient.invalidateQueries({ queryKey });
    },
    onSuccess: onAssigned,
  });

  if (pending.error) {
    return <p role="alert" className="text-xs text-error">{errorText(pending.error, 'Could not check for unassigned records.')}</p>;
  }
  const records = pending.data?.records ?? [];
  const total = pending.data?.total ?? 0;
  if (!total && !assign.isSuccess) return null;
  const bulk = !!pending.data?.bulk_allowed;
  const chosen = records.filter((r) => picked.includes(keyOf(r)));

  const confirmAndAssign = (targets: UnassignedRecord[]) => {
    const linked = targets.reduce((n, r) => n + r.linked.length, 0);
    const what = targets.length === 1 ? `"${targets[0].name}"` : `${targets.length} records`;
    const extra = linked ? ' Linked records move with it.' : '';
    if (window.confirm(`Assign ${what} to "${workspaceName}"?${extra} This cannot be undone.`)) assign.mutate(targets);
  };

  return (
    <section aria-label="Unassigned records" className="rounded-lg border border-theme p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-text-secondary">
          {total ? `${total} record(s) without a team workspace can be assigned to ${workspaceName}.` : 'No unassigned records remain.'}
        </p>
        {total > 0 && (
          <NeonButton size="sm" variant="secondary" onClick={() => setOpen((v) => !v)}>
            {open ? 'Hide' : 'Review and assign'}
          </NeonButton>
        )}
      </div>
      {assign.isError && <p role="alert" className="mt-2 text-sm text-error">{errorText(assign.error, 'Could not assign.')}</p>}
      {assign.isSuccess && <p role="status" className="mt-2 text-sm text-text-secondary">Assigned {assign.data.assigned.length} record(s).</p>}
      {open && total > 0 && (
        <div className="mt-3 space-y-2">
          {!bulk && (
            <p className="text-xs text-text-secondary">
              You can assign records you created. Workspace owners and admins also see a member&apos;s records once that
              member belongs only to this workspace and has created something in it; membership alone is not enough.
            </p>
          )}
          <ul className="max-h-80 space-y-1 overflow-y-auto">
            {records.map((r) => (
              <li key={keyOf(r)} className="flex items-center justify-between gap-3 rounded bg-veil/5 px-3 py-1.5 text-sm">
                <label className="flex min-w-0 items-center gap-2">
                  {bulk && (
                    <input
                      type="checkbox"
                      checked={picked.includes(keyOf(r))}
                      onChange={(e) => setPicked((p) => (e.target.checked ? [...p, keyOf(r)] : p.filter((k) => k !== keyOf(r))))}
                    />
                  )}
                  <span className="truncate text-text-primary" title={r.id}>{r.name}</span>
                </label>
                <span className="flex shrink-0 items-center gap-3 text-xs text-text-secondary">
                  {TYPE_LABELS[r.type]}
                  {r.linked.length > 0 && ` · ${r.linked.length} linked`}
                  {` · created by ${r.created_by || 'unknown'}`}
                  <NeonButton size="sm" variant="ghost" disabled={assign.isPending} onClick={() => confirmAndAssign([r])}>Assign</NeonButton>
                </span>
              </li>
            ))}
          </ul>
          {total > records.length && <p className="text-xs text-text-secondary">Showing the newest {records.length} of {total}.</p>}
          {bulk && (
            <div className="flex gap-2">
              <NeonButton size="sm" variant="ghost" onClick={() => setPicked(records.map(keyOf))}>Select all shown</NeonButton>
              <NeonButton size="sm" disabled={!chosen.length} isLoading={assign.isPending} onClick={() => confirmAndAssign(chosen)}>
                Assign selected ({chosen.length})
              </NeonButton>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
