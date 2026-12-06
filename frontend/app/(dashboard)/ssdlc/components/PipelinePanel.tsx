'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Workflow } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { ssdlcApi, type SSDLCPipelineRun, type SSDLCWorkspace } from '@/lib/api/ssdlc';
import { scannerModulesApi } from '@/lib/api/scanner-modules';
import type { SaaSIntake } from '@/lib/api/saas-intake';
import { isLiveStatus, progressPercent } from '@/components/features/scan-lifecycle/logic';
import { apiErrorMessage, inputClass } from './helpers';

function QueuedRun({ run, workspaceId, onChanged }: { run: SSDLCPipelineRun; workspaceId: string; onChanged: () => void }) {
  const query = useQuery({
    queryKey: ['scanner-module-run', run.run_id],
    queryFn: () => scannerModulesApi.getRun(run.run_id),
    refetchInterval: (q) => (!q.state.data || isLiveStatus(q.state.data.status) ? 3000 : false),
  });
  const attach = useMutation({
    mutationFn: () => ssdlcApi.attachScan(workspaceId, { source: 'scanner_module', scan_id: run.run_id }),
    onSuccess: onChanged,
  });
  // An incomplete run is attached as "pending": it does not pass the control.
  const pending = attach.data?.evidence?.find((e) => e.reference === `scanner_module:${run.run_id}`)?.status === 'pending';
  const status = query.data?.status ?? run.status;
  const pct = progressPercent(query.data?.progress);

  return (
    <li className="space-y-1 rounded border border-veil/10 p-3 text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-medium text-text-primary">{run.module_id}</span>
        <span className="font-code text-xs text-text-secondary">{run.run_id}</span>
        <span className="text-text-secondary">
          {status}
          {isLiveStatus(status) && pct !== null ? ` ${pct}%` : ''}
        </span>
        {status === 'completed' && !attach.isSuccess && (
          <NeonButton size="sm" variant="secondary" isLoading={attach.isPending} onClick={() => attach.mutate()}>
            Attach to workspace
          </NeonButton>
        )}
        {attach.isSuccess && (pending
          ? <span className="text-amber-700 dark:text-amber-300">Attached, control pending (incomplete run)</span>
          : <span className="text-green-700 dark:text-green-300">Attached</span>)}
      </div>
      {query.data?.progress?.error && <p className="text-red-700 dark:text-red-300">{query.data.progress.error}</p>}
      {query.isError && <p className="text-amber-700 dark:text-amber-300">Status unavailable: {apiErrorMessage(query.error, 'request failed')}</p>}
      {attach.isError && <p className="text-red-700 dark:text-red-300">{apiErrorMessage(attach.error, 'Could not attach the run')}</p>}
    </li>
  );
}

/** Queue live-safe scanner modules against a target from the linked intake's allow-list. Mount with key={ws.id}. */
export function PipelinePanel({ ws, intake, onChanged }: { ws: SSDLCWorkspace; intake?: SaaSIntake; onChanged: () => void }) {
  const [target, setTarget] = useState('');
  const [selected, setSelected] = useState<string[]>([]);
  const [confirming, setConfirming] = useState(false);

  const modules = useQuery({ queryKey: ['scanner-modules', 'all'], queryFn: () => scannerModulesApi.list() });
  const runnable = (modules.data || []).filter((m) => m.maturity === 'live-safe');
  const targets = Array.from(
    new Set([...(intake?.testing_boundaries?.in_scope ?? []), ...(intake?.domains ?? []), ...(intake?.api_endpoints ?? [])])
  );

  const mutation = useMutation({
    mutationFn: () => ssdlcApi.pipeline(ws.id, { target, modules: selected }),
    onSuccess: onChanged,
  });

  const blocked = !ws.intake_id
    ? 'Link this workspace to a SaaS intake to run a testing pipeline.'
    : !intake
      ? 'The linked intake is not available to you (it may be outside the loaded list or you lack access).'
      : !intake.readiness?.ready_for_authenticated_recon
        ? 'The linked intake is not yet approved and ready for testing.'
        : !targets.length
          ? 'The intake lists no in-scope targets.'
          : null;

  const toggle = (id: string) => {
    setConfirming(false);
    setSelected((list) => (list.includes(id) ? list.filter((m) => m !== id) : [...list, id]));
  };

  return (
    <Panel
      title="Authorized testing pipeline"
      icon={Workflow}
      subtitle="Runs live-safe scanner modules against an intake-approved target, bounded by the intake rate limits."
    >
      {blocked ? (
        <p className="text-sm text-text-secondary">{blocked}</p>
      ) : (
        <div className="space-y-3">
          <select
            className={`${inputClass} w-full`}
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
              setConfirming(false);
            }}
            aria-label="Pipeline target"
          >
            <option value="">Select an approved target</option>
            {targets.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
          {modules.isLoading ? (
            <p className="text-sm text-text-secondary">Loading modules...</p>
          ) : modules.isError ? (
            <p role="alert" className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(modules.error, 'Could not load scanner modules')}</p>
          ) : runnable.length === 0 ? (
            <p className="text-sm text-text-secondary">No scanner module is currently runnable.</p>
          ) : (
            <div className="grid max-h-60 gap-1 overflow-auto rounded border border-veil/10 p-2 md:grid-cols-2">
              {runnable.map((m) => (
                <label key={m.module_id} className="flex items-start gap-2 text-sm text-text-secondary" title={m.description}>
                  <input type="checkbox" className="mt-1" checked={selected.includes(m.module_id)} onChange={() => toggle(m.module_id)} />
                  <span>
                    {m.name} <span className="text-xs">({m.risk_level} risk)</span>
                  </span>
                </label>
              ))}
            </div>
          )}
          {!confirming ? (
            <NeonButton size="sm" disabled={!target || !selected.length} isLoading={mutation.isPending} onClick={() => setConfirming(true)}>
              Review pipeline ({selected.length} module{selected.length === 1 ? '' : 's'})
            </NeonButton>
          ) : (
            <div role="alertdialog" aria-label="Confirm pipeline" className="space-y-2 rounded border border-veil/10 bg-veil/5 p-3 text-sm">
              <p className="break-words text-text-primary">
                Start {selected.length} live scan(s) against <span className="font-code">{target}</span> now?
              </p>
              <p className="text-text-secondary">
                Limit {intake?.rate_limits?.max_requests_per_second ?? 1} request(s)/s, concurrency {intake?.rate_limits?.max_concurrency ?? 1}.
                {intake?.rate_limits?.test_window ? ` Agreed test window: ${intake.rate_limits.test_window}.` : ''}
                {intake?.approval_gates?.approval_ticket ? ` Ticket: ${intake.approval_gates.approval_ticket}.` : ''}
              </p>
              <div className="flex gap-2">
                <NeonButton
                  size="sm"
                  onClick={() => {
                    setConfirming(false);
                    mutation.mutate();
                  }}
                >
                  Start scans
                </NeonButton>
                <NeonButton size="sm" variant="ghost" onClick={() => setConfirming(false)}>
                  Cancel
                </NeonButton>
              </div>
            </div>
          )}
          {mutation.isError && <p role="alert" className="text-sm text-red-700 dark:text-red-300">{apiErrorMessage(mutation.error, 'Could not start the pipeline')}</p>}
        </div>
      )}
      {mutation.data && (
        <div className="mt-3 space-y-2">
          <p className="break-all text-xs text-text-secondary">
            Queued against {mutation.data.target}. The control stays pending until a completed run is attached.
          </p>
          <ul className="space-y-2">
            {mutation.data.runs.map((run) => (
              <QueuedRun key={run.run_id} run={run} workspaceId={ws.id} onChanged={onChanged} />
            ))}
          </ul>
        </div>
      )}
    </Panel>
  );
}
