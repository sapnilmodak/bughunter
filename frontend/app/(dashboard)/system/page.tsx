'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { systemApi } from '@/lib/api/system';
import { Settings, Power, PowerOff, AlertTriangle, PackageCheck, CheckCircle2, XCircle } from 'lucide-react';
import { LiveEventFeed } from '@/components/realtime/LiveEventFeed';
import { ResourcePanel } from '@/components/features/system/ResourcePanel';
import { asArray } from '@/lib/utils/asArray';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Banner, Btn, ConfirmDialog, Dot, ErrorBlock, LoadingBlock, Panel, SettingGroup, SettingRow, Tag } from '@/components/admin/AdminKit';

export default function SystemPage() {
  const queryClient = useQueryClient();
  const [confirmDisable, setConfirmDisable] = useState(false);

  const { data: status, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['autonomous-status'],
    queryFn: () => systemApi.getAutonomousStatus(),
  });

  const { data: toolkitStatus, isLoading: isToolkitLoading } = useQuery({
    queryKey: ['binary-toolkit-status'],
    queryFn: () => systemApi.getBinaryToolkitStatus(),
    refetchInterval: 30000,
  });

  const toggleMutation = useMutation({
    mutationFn: (enabled: boolean) => systemApi.toggleAutonomous(enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['autonomous-status'] });
    },
  });

  const tools = asArray<NonNullable<typeof toolkitStatus>['tools'][number]>(toolkitStatus?.tools);
  const enabled = Boolean(status?.enabled);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'System Controls']} title="System Controls" icon={Settings} subtitle="Manage system settings and autonomous mode" />

      {isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={3} />
      ) : isError ? (
        <ErrorBlock title="Could not load system controls" error={error} onRetry={() => refetch()} />
      ) : (
        <>
          <div className="console-stack">
            <SettingGroup title="Autonomous mode" description="Let the platform run discovery and testing without an operator.">
              <SettingRow label="Status" help={status?.message}>
                <Dot tone={enabled ? 'green' : 'amber'} pulse={enabled}>{enabled ? 'Enabled' : 'Disabled'}</Dot>
              </SettingRow>
              <SettingRow label={enabled ? 'Disable autonomous mode' : 'Enable autonomous mode'} help={enabled ? 'Stops all autonomous operations immediately.' : 'Autonomous operations resume on the next cycle.'}>
                <Btn
                  tone={enabled ? 'danger' : 'primary'}
                  icon={enabled ? PowerOff : Power}
                  loading={toggleMutation.isPending}
                  onClick={() => (enabled ? setConfirmDisable(true) : toggleMutation.mutate(true))}
                >
                  {enabled ? 'Disable' : 'Enable'}
                </Btn>
              </SettingRow>
            </SettingGroup>
            {toggleMutation.isError && <Banner tone="red">{(toggleMutation.error as Error)?.message || 'Could not change autonomous mode'}</Banner>}
            <Banner tone="amber" icon={AlertTriangle}>
              <b>Warning.</b> Disabling autonomous mode will stop all autonomous operations immediately.
            </Banner>
          </div>

          <ResourcePanel />

          <div className="adm-split">
            <Panel
              title={<><PackageCheck aria-hidden /> Binary Toolkit</>}
              sub="Reverse engineering and firmware analysis commands available to the API runtime."
              aside={
                toolkitStatus?.validated ? (
                  <Tag tone="green">Validated</Tag>
                ) : (
                  <Tag tone="amber">{isToolkitLoading ? 'Checking' : 'Partial'}</Tag>
                )
              }
              flush
            >
              <div className="tz-strip" style={{ border: 0, borderRadius: 0, borderBottom: '1px solid var(--hair)', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
                <div className="tz-strip-cell"><div className="tz-strip-label">Installed</div><div className="tz-strip-value">{toolkitStatus?.installed_count ?? '-'}</div></div>
                <div className="tz-strip-cell"><div className="tz-strip-label">Total</div><div className="tz-strip-value">{toolkitStatus?.total_count ?? '-'}</div></div>
                <div className="tz-strip-cell">
                  <div className="tz-strip-label">Missing</div>
                  <div className="tz-strip-value" style={{ color: toolkitStatus?.missing_count ? 'var(--red)' : toolkitStatus ? 'var(--green)' : undefined }}>{toolkitStatus?.missing_count ?? '-'}</div>
                </div>
              </div>
              <div className="adm-toollist">
                {tools.map((tool) => (
                  <div key={tool.name} className="adm-toolrow">
                    <div>
                      <strong>{tool.label}</strong>
                      <small title={tool.path || undefined}>{tool.category}{tool.path ? ` · ${tool.path}` : ''}</small>
                    </div>
                    {tool.installed ? (
                      <CheckCircle2 size={16} style={{ color: 'var(--green)', flex: 'none' }} aria-label="Installed" />
                    ) : (
                      <XCircle size={16} style={{ color: 'var(--red)', flex: 'none' }} aria-label="Missing" />
                    )}
                  </div>
                ))}
                {!toolkitStatus && (
                  <div className="adm-toolrow">
                    <span className="tz-skel" style={{ width: '60%' }} />
                    <small>Checking toolkit inventory...</small>
                  </div>
                )}
                {toolkitStatus && tools.length === 0 && <EmptyBlock icon={PackageCheck} title="No tools reported" text="The toolkit manifest is empty." />}
              </div>
            </Panel>

            <div style={{ minWidth: 0 }}>
              <LiveEventFeed />
            </div>
          </div>
        </>
      )}

      <ConfirmDialog
        open={confirmDisable}
        title="Disable autonomous mode"
        confirmLabel="Disable"
        busy={toggleMutation.isPending}
        onCancel={() => setConfirmDisable(false)}
        onConfirm={() => toggleMutation.mutate(false, { onSettled: () => setConfirmDisable(false) })}
      >
        This stops <b>all autonomous operations immediately</b>, including work already in progress.
      </ConfirmDialog>
    </div>
  );
}
