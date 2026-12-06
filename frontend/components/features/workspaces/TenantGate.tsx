'use client';

import { Fragment, ReactNode, useEffect, useState } from 'react';
import Link from 'next/link';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AssignRecordsPanel } from '@/components/features/workspaces/AssignRecordsPanel';
import { storedTenant, storeTenant } from '@/lib/api/tenant';
import { workspacesApi } from '@/lib/api/workspaces';

/** Query keys whose data belongs to one team workspace. */
const SCOPED_KEYS = [
  'ssdlc', 'saas-', 'mobile-scan', 'sast-scan', 'sca-scan', 'secrets-scan', 'container-scan', 'cspm-scan',
  'code-audit', 'pipeline-list', 'pipeline-run', 'pipeline-options', 'pipeline-preflight', 'history-hero', //'history-hero' is the recent-scans strip of the upload pages
];
const isScoped = (q: { queryKey: readonly unknown[] }) => SCOPED_KEYS.some((k) => String(q.queryKey[0]).startsWith(k));

/**
 * Renders its page only once a workspace the user belongs to is selected, and remounts it with
 * fresh data when the selection changes.
 */
export function TenantGate({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const { data, error } = useQuery({ queryKey: ['tenant', 'workspaces'], queryFn: () => workspacesApi.list() });
  const [selected, setSelected] = useState<string>();
  const list = data?.workspaces ?? [];

  const choose = (workspaceId: string) => {
    if (workspaceId !== storedTenant()) {
      queryClient.removeQueries({ predicate: isScoped });
    }
    storeTenant(workspaceId);
    setSelected(workspaceId);
  };

  useEffect(() => {
    if (!data) return;
    const mine = data.workspaces ?? [];
    const kept = mine.find((w) => w.workspace_id === storedTenant());
    choose((kept ?? mine[0])?.workspace_id ?? '');
    // `choose` only writes storage and state; re-run when the membership list changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data]);

  if (error) return <p role="alert" className="text-sm text-error">Could not load your workspaces. Reload to try again.</p>;
  if (selected === undefined) return <LoadingSpinner />;
  if (!selected) {
    return (
      <p className="text-sm text-text-secondary">
        This area belongs to a team workspace. <Link href="/workspaces" className="text-primary underline">Create or join a workspace</Link> to continue.
      </p>
    );
  }
  return (
    <div className="space-y-4">
      <label className="flex items-center justify-end gap-2 text-xs text-text-secondary">
        Team workspace
        <select aria-label="Team workspace" value={selected} onChange={(e) => choose(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
          {list.map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
        </select>
      </label>
      <AssignRecordsPanel
        key={`assign-${selected}`}
        workspaceId={selected}
        workspaceName={list.find((w) => w.workspace_id === selected)?.name ?? selected}
        onAssigned={() => queryClient.invalidateQueries({ predicate: isScoped })}
      />
      <Fragment key={selected}>{children}</Fragment>
    </div>
  );
}
