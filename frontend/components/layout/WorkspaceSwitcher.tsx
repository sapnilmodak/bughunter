'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { billingApi } from '@/lib/api/billing';
import { workspacesApi } from '@/lib/api/workspaces';
import { useAuthStore } from '@/lib/store/authStore';
import { WORKSPACE_EVENT, getSelectedWorkspace, selectWorkspace, setPlanEnforcement } from '@/lib/workspace';

/**
 * The workspace scans are charged to. Shown only while plan limits apply to this user (platform
 * administrators are exempt); the choice is then sent with every write request.
 */
export function WorkspaceSwitcher() {
  const role = useAuthStore((s) => s.user?.role);
  const status = useQuery({ queryKey: ['billing-status'], queryFn: () => billingApi.getStatus(), staleTime: 60_000 });
  const applies = status.data?.enforcement_enabled === true && role !== 'admin';
  const workspaces = useQuery({ queryKey: ['workspaces'], queryFn: () => workspacesApi.list(), enabled: applies });
  const [selected, setSelected] = useState('');

  useEffect(() => {
    setPlanEnforcement(applies);
    return () => setPlanEnforcement(false);
  }, [applies]);

  useEffect(() => {
    const sync = () => setSelected(getSelectedWorkspace());
    sync();
    window.addEventListener(WORKSPACE_EVENT, sync);
    return () => window.removeEventListener(WORKSPACE_EVENT, sync);
  }, []);

  const list = Array.isArray(workspaces.data?.workspaces) ? workspaces.data!.workspaces : [];

  // A remembered workspace the user no longer belongs to would get every request refused.
  useEffect(() => {
    if (applies && list.length > 0 && !list.some((w) => w.workspace_id === selected)) {
      selectWorkspace(list[0].workspace_id);
    }
  }, [applies, list, selected]);

  if (!applies || list.length === 0) return null;

  return (
    <label className="flex items-center gap-2 text-[12px] text-text-secondary" title="Scans are charged to this workspace">
      <span className="hidden md:inline">Workspace</span>
      <select
        aria-label="Active workspace"
        value={selected}
        onChange={(e) => selectWorkspace(e.target.value)}
        className="max-w-[12rem] rounded-lg border border-theme bg-transparent px-2 py-1 text-[12.5px] text-text-primary"
      >
        {list.map((w) => (
          <option key={w.workspace_id} value={w.workspace_id}>
            {w.name}
          </option>
        ))}
      </select>
    </label>
  );
}
