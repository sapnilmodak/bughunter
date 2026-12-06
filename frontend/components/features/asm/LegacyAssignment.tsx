'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { asmMonitoringApi } from '@/lib/api/asm-monitoring';
import { Card, Tag, errMsg } from '@/components/features/analysis-kit';

/**
 * ASM data recorded without an owner. Only platform administrators see it, and monitors read it
 * only after one of them assigns it to a workspace. Render for administrators only.
 */
export function LegacyAssignment({ workspaceId, workspaceName }: { workspaceId: string; workspaceName: string }) {
  const queryClient = useQueryClient();
  const [chosen, setChosen] = useState<string[]>([]);
  const legacy = useQuery({ queryKey: ['asm-legacy'], queryFn: () => asmMonitoringApi.legacy(), retry: false });
  const assign = useMutation({
    mutationFn: () => asmMonitoringApi.assignLegacy(workspaceId, chosen),
    onSuccess: () => {
      setChosen([]);
      ['asm-legacy', 'asm-mon-roots'].forEach((key) => void queryClient.invalidateQueries({ queryKey: [key] }));
    },
  });
  const items = legacy.data?.items ?? [];
  if (items.length === 0 && !assign.isSuccess) return null;

  return (
    <Card title="Unassigned ASM data" sub="Recorded without an owner. Assigning it is audited and cannot be undone here.">
      <div style={{ display: 'grid', gap: 10, fontSize: 13 }}>
        {items.map((item) => (
          <label key={item.root_target} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
            <input
              type="checkbox"
              checked={chosen.includes(item.root_target)}
              onChange={(e) => setChosen((now) => (e.target.checked ? [...now, item.root_target] : now.filter((x) => x !== item.root_target)))}
            />
            <span className="tz-mono">{item.root_target}</span>
            <Tag>{item.assets} assets</Tag>
            <Tag>{item.snapshots} snapshots</Tag>
          </label>
        ))}
        {assign.isError && <div role="alert" style={{ color: 'var(--red)' }}>{errMsg(assign.error, 'Nothing was assigned')}</div>}
        {assign.isSuccess && (
          <div role="status" style={{ color: 'var(--green)' }}>
            Assigned {assign.data.assigned.reduce((n, a) => n + a.assets, 0)} assets.
            {assign.data.assigned.some((a) => a.assets_left > 0) && ' Assets the workspace already had were left unassigned.'}
          </div>
        )}
        <div>
          <button
            type="button"
            className="tz-btn"
            disabled={!workspaceId || chosen.length === 0 || assign.isPending}
            onClick={() => {
              if (window.confirm(`Assign ${chosen.length} root target(s) to the workspace "${workspaceName}"?`)) assign.mutate();
            }}
          >
            {assign.isPending ? 'Assigning...' : `Assign to ${workspaceName || 'the selected workspace'}`}
          </button>
        </div>
      </div>
    </Card>
  );
}
