'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { SlidersHorizontal } from 'lucide-react';
import { Card } from '@/components/features/scans/TriageKit';
import { Field } from '@/app/(dashboard)/_ops/ops';
import { billingApi } from '@/lib/api/billing';

interface Props {
  /** The administrator's own workspaces, offered as suggestions; any workspace ID may be typed. */
  workspaces: Array<{ workspace_id: string; name: string }>;
  initialWorkspaceId: string;
}

/** An empty field means unlimited; anything but a whole number is rejected. */
function parseLimit(value: string): number | null | undefined {
  if (!value.trim()) return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 ? n : undefined;
}

/** Platform administrators grant module packs and set the quota of a workspace. */
export function PlanAdmin({ workspaces, initialWorkspaceId }: Props) {
  const queryClient = useQueryClient();
  const [workspaceId, setWorkspaceId] = useState('');
  const [packs, setPacks] = useState<string[]>([]);
  const [maxScans, setMaxScans] = useState('');
  const [maxUsers, setMaxUsers] = useState('');

  useEffect(() => {
    if (!workspaceId && initialWorkspaceId) setWorkspaceId(initialWorkspaceId);
  }, [workspaceId, initialWorkspaceId]);

  const id = workspaceId.trim();
  const limits = useQuery({
    queryKey: ['billing-limits', id],
    queryFn: () => billingApi.getLimits(id),
    enabled: Boolean(id),
    retry: false,
  });
  const data = limits.data?.workspace_id === id ? limits.data : undefined;

  // The form shows what is stored; saving replaces it.
  useEffect(() => {
    if (!data) return;
    setPacks(data.module_packs.filter((p) => p.granted_by_admin).map((p) => p.pack));
    setMaxScans(data.quota?.max_scans?.toString() ?? '');
    setMaxUsers(data.quota?.max_users?.toString() ?? '');
  }, [data]);

  const scans = parseLimit(maxScans);
  const users = parseLimit(maxUsers);
  const save = useMutation({
    mutationFn: () => billingApi.setLimits(id, { module_packs: packs, max_scans: scans ?? null, max_users: users ?? null }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['billing-limits'] }),
  });

  return (
    <Card title="Plan administration" icon={SlidersHorizontal} sub="Grant module packs and set quotas. Platform administrators only.">
      <div style={{ display: 'grid', gap: 16, maxWidth: 520 }}>
        <Field label="Workspace ID" hint="Pick one of your workspaces or paste the ID of any other.">
          <input list="plan-admin-workspaces" value={workspaceId} onChange={(e) => { setWorkspaceId(e.target.value); save.reset(); }} spellCheck={false} />
        </Field>
        <datalist id="plan-admin-workspaces">
          {workspaces.map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
        </datalist>
        {limits.isError && <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>The limits of this workspace could not be read.</div>}
        {data && (
          <>
            <fieldset style={{ border: 0, margin: 0, padding: 0, display: 'grid', gap: 8, fontSize: 13 }}>
              <legend style={{ marginBottom: 8 }}>Module packs granted by an administrator</legend>
              {data.module_packs.map((p) => (
                <label key={p.pack} style={{ display: 'flex', gap: 10, alignItems: 'baseline' }}>
                  <input
                    type="checkbox"
                    checked={packs.includes(p.pack)}
                    onChange={(e) => setPacks((now) => (e.target.checked ? [...now, p.pack] : now.filter((x) => x !== p.pack)))}
                  />
                  <span><strong>{p.pack}</strong> <span style={{ color: 'rgb(var(--c-muted))' }}>{p.modules.join(', ')}</span></span>
                </label>
              ))}
            </fieldset>
            <Field label="Scan quota" hint={`Used so far: ${data.usage.scans}. Empty means unlimited.`} error={scans === undefined ? 'Enter a whole number of 0 or more.' : undefined}>
              <input inputMode="numeric" value={maxScans} onChange={(e) => setMaxScans(e.target.value)} placeholder="unlimited" />
            </Field>
            <Field label="Member quota" hint={`Members now: ${data.usage.users}. Empty means unlimited.`} error={users === undefined ? 'Enter a whole number of 0 or more.' : undefined}>
              <input inputMode="numeric" value={maxUsers} onChange={(e) => setMaxUsers(e.target.value)} placeholder="unlimited" />
            </Field>
          </>
        )}
        {save.isError && <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>{(save.error as { message?: string })?.message || 'The limits were not saved.'}</div>}
        {save.isSuccess && <div role="status" style={{ fontSize: 13, color: 'var(--green)' }}>Saved.</div>}
        <div>
          <button
            type="button"
            className="tz-btn"
            data-tone="primary"
            disabled={!data || scans === undefined || users === undefined || save.isPending}
            onClick={() => save.mutate()}
          >
            {save.isPending ? 'Saving...' : 'Save plan limits'}
          </button>
        </div>
      </div>
    </Card>
  );
}
