'use client';

import { ChangeEvent, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileArchive, Globe, History, Loader2, Zap } from 'lucide-react';
import { NeonButton } from '@/components/ui/NeonButton';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Panel } from '@/components/console';
import { saasIntakeDiscoveryApi, type DiscoveryApplyResult, type DiscoveryJob } from '@/lib/api/saas-intake-discovery';
import { DiscoveryReviewPanel } from './DiscoveryReviewPanel';
import { DeleteScanButton, LiveStatus, useLiveProgress } from '@/components/features/scan-lifecycle/ScanLifecycle';
import { Banner, Chip, EmptyState, RelTime, StatusLabel, TableShell, Trunc } from './ui';

/** Mount with key={intakeId} so a run opened for one intake never carries over to another. */
export function DiscoveryPanel({ intakeId, onApplied }: { intakeId: string | null; onApplied?: (result: DiscoveryApplyResult) => void }) {
  const queryClient = useQueryClient();
  const [target, setTarget] = useState('');
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [authError, setAuthError] = useState<{ target: string; message: string } | null>(null);
  const [showHistory, setShowHistory] = useState(false);

  const jobQuery = useQuery({
    queryKey: ['saas-intake-discovery-job', activeJobId],
    queryFn: () => saasIntakeDiscoveryApi.get(activeJobId as string),
    enabled: Boolean(activeJobId),
    // Live updates come from /progress below; this slow refetch is only a fallback.
    refetchInterval: (query) => (query.state.data?.status === 'running' ? 15000 : false),
  });

  const live = useLiveProgress({
    queryKey: ['saas-intake-discovery-job', activeJobId],
    status: jobQuery.data?.status,
    fetchProgress: () => saasIntakeDiscoveryApi.getProgress(activeJobId as string),
  });

  const historyQuery = useQuery({
    queryKey: ['saas-intake-discovery-history', intakeId],
    queryFn: () => saasIntakeDiscoveryApi.listForIntake(intakeId as string),
    enabled: Boolean(intakeId) && showHistory,
  });

  const startUrlMutation = useMutation({
    mutationFn: () => saasIntakeDiscoveryApi.startUrlDiscovery(target.trim(), intakeId || undefined),
    onSuccess: (result) => {
      setAuthError(null);
      setActiveJobId(result.job_id);
    },
    onError: (error: unknown) => {
      const err = error as { details?: { error?: string; target?: string; message?: string }; message?: string };
      if (err?.details?.error === 'target_not_authorized') {
        setAuthError({ target: err.details.target || target, message: err.details.message || 'Target is not authorized.' });
      }
    },
  });

  const startZipMutation = useMutation({
    mutationFn: (file: File) => saasIntakeDiscoveryApi.startZipDiscovery(file, intakeId || undefined),
    onSuccess: (result) => setActiveJobId(result.job_id),
  });

  const applyMutation = useMutation({
    mutationFn: (acceptedFields: Record<string, boolean>) =>
      saasIntakeDiscoveryApi.apply(activeJobId as string, intakeId as string, acceptedFields),
    onSuccess: (result) => {
      onApplied?.(result);
      queryClient.invalidateQueries({ queryKey: ['saas-intake'] });
      queryClient.invalidateQueries({ queryKey: ['saas-intake-discovery-job', activeJobId] });
      queryClient.invalidateQueries({ queryKey: ['saas-intake-discovery-history', intakeId] });
    },
  });

  function openFromHistory(jobId: string) {
    applyMutation.reset();
    setActiveJobId(jobId);
  }

  function handleZipChange(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) startZipMutation.mutate(file);
    event.target.value = '';
  }

  // Discovery only ever suggests scope: nothing reaches the intake until the
  // reviewer selects fields in the review panel and applies them.
  const loaded: DiscoveryJob | undefined = jobQuery.data;
  const job = loaded && (!loaded.intake_id || loaded.intake_id === intakeId) ? loaded : undefined;
  const running = job?.status === 'running' || startUrlMutation.isPending || startZipMutation.isPending;

  const sourceBox = 'rounded-lg border border-veil/10 bg-veil/[0.03] p-4';

  return (
    <div className="space-y-4">
      <Panel
        title="Auto-Discovery"
        icon={Zap}
        subtitle="Pre-fill this intake from a URL/domain or an uploaded codebase — every suggestion is reviewed before it's applied."
      >
        {!intakeId ? (
          <div className="mb-4 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning">
            Save this intake once before running discovery.
          </div>
        ) : null}

        <div className="grid gap-4 lg:grid-cols-2">
          <div className={sourceBox}>
            <div className="mb-3 flex items-center gap-2">
              <Globe className="h-4 w-4 text-accent" aria-hidden />
              <h3 className="text-sm font-medium text-text-primary">From a URL or domain</h3>
            </div>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                value={target}
                onChange={(event) => setTarget(event.target.value)}
                placeholder="example.com"
                aria-label="Discovery target"
                disabled={!intakeId || running}
                className="w-full disabled:opacity-50"
              />
              <NeonButton
                variant="secondary"
                onClick={() => startUrlMutation.mutate()}
                disabled={!intakeId || !target.trim() || running}
                isLoading={startUrlMutation.isPending}
                className="shrink-0"
              >
                <Globe className="mr-2 h-4 w-4" />
                Discover from URL
              </NeonButton>
            </div>
            <p className="mt-2 text-[11px] text-text-muted">Passive recon against an authorized target. Suggested domains, subdomains and API endpoints wait for your review.</p>
          </div>
          <div className={sourceBox}>
            <div className="mb-3 flex items-center gap-2">
              <FileArchive className="h-4 w-4 text-accent" aria-hidden />
              <h3 className="text-sm font-medium text-text-primary">From a codebase archive</h3>
            </div>
            <label
              className={`flex h-[38px] w-full items-center justify-center gap-2 rounded-lg border border-dashed px-4 text-sm ${
                !intakeId || running
                  ? 'cursor-not-allowed border-veil/10 text-text-muted opacity-50'
                  : 'cursor-pointer border-veil/25 text-text-primary hover:border-accent'
              }`}
            >
              {startZipMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileArchive className="h-4 w-4" />}
              Analyze Codebase (.zip)
              <input type="file" accept=".zip" onChange={handleZipChange} disabled={!intakeId || running} className="hidden" />
            </label>
            <p className="mt-2 text-[11px] text-text-muted">Auth-method guesses from code are low confidence and always need your review.</p>
          </div>
        </div>

        {authError ? (
          <div className="mt-4">
            <Banner tone="error">
              <code>{authError.target}</code> is not an authorized target. {authError.message}{' '}
              <a href="/authorized-targets" className="underline hover:text-error">Add it under Authorized Targets</a> before running discovery.
            </Banner>
          </div>
        ) : null}

        {job && job.status === 'running' ? (
          <div className="mt-4 flex items-center gap-2 rounded-lg border border-veil/10 bg-veil/[0.03] px-3 py-2.5 text-sm text-text-secondary">
            <LoadingSpinner size="sm" />
            Discovery running{(live.progress ?? job.progress)?.stage ? ` - ${(live.progress ?? job.progress)?.stage}` : ''}...
            {typeof live.progress?.percentage === 'number' ? <b>{Math.round(live.progress.percentage)}%</b> : null}
            {live.error ? <span className="text-warning">Progress unavailable: {live.error}</span> : null}
          </div>
        ) : null}

        {jobQuery.isError ? (
          <div className="mt-4">
            <Banner tone="error">Could not load the discovery run: {(jobQuery.error as { message?: string })?.message || 'Request failed'}</Banner>
          </div>
        ) : null}

        {job && job.status === 'failed' ? (
          <div className="mt-4">
            <Banner tone="error">Discovery failed: {job.progress?.error || 'Unknown error'}</Banner>
          </div>
        ) : null}

        {job && job.status === 'completed' && intakeId ? (
          <div className="mt-4">
            {applyMutation.isSuccess ? (
              <div className="mb-3">
                <Banner tone="success">Selected fields were applied to this intake: {applyMutation.data.apply_summary.applied_fields.join(', ') || 'none'}.</Banner>
              </div>
            ) : null}
            {applyMutation.isError ? (
              <div className="mb-3">
                <Banner tone="error">Could not apply: {(applyMutation.error as { message?: string })?.message || 'Request failed'}</Banner>
              </div>
            ) : null}
            <DiscoveryReviewPanel
              job={job}
              isApplying={applyMutation.isPending}
              onApply={(acceptedFields) => applyMutation.mutate(acceptedFields)}
            />
            {(job.candidate?.unmapped_notes || []).length ? (
              <div className="mt-3 rounded-lg border border-veil/10 bg-veil/[0.03] p-3 text-xs text-text-muted">
                {(job.candidate?.unmapped_notes || []).map((note, index) => (
                  <p key={index}>{note}</p>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}
      </Panel>

      {intakeId ? (
        <Panel
          title="Discovery history"
          icon={History}
          aside={
            <button
              type="button"
              onClick={() => setShowHistory((prev) => !prev)}
              className="flex h-8 items-center gap-1.5 rounded-lg border border-veil/15 px-3 text-xs text-text-secondary hover:border-accent hover:text-accent"
            >
              <History className="h-3.5 w-3.5" />
              {showHistory ? 'Hide' : 'Show'} discovery history
            </button>
          }
        >
          {showHistory ? (
            historyQuery.isLoading ? (
              <LoadingSpinner size="sm" />
            ) : (historyQuery.data || []).length ? (
              <TableShell minWidth={620} maxHeight={320}>
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Status</th>
                    <th>Applied</th>
                    <th>Started</th>
                    <th aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {(historyQuery.data || []).map((item) => (
                    <tr key={item.job_id}>
                      <td className="max-w-[280px]">
                        <span className="flex items-center gap-2">
                          {item.source_type === 'url_recon' ? <Globe className="h-3.5 w-3.5 shrink-0 text-accent" /> : <FileArchive className="h-3.5 w-3.5 shrink-0 text-accent" />}
                          <Trunc text={item.source_ref || item.source_type} className="text-text-secondary" />
                        </span>
                      </td>
                      <td>
                        {item.status === 'running' ? (
                          <LiveStatus
                            status={item.status}
                            listKey={['saas-intake-discovery-history', intakeId]}
                            scanId={item.job_id}
                            fetchProgress={() => saasIntakeDiscoveryApi.getProgress(item.job_id)}
                          />
                        ) : (
                          <StatusLabel tone={item.status === 'completed' ? 'success' : item.status === 'failed' ? 'error' : 'warn'}>{item.status}</StatusLabel>
                        )}
                      </td>
                      <td>{item.applied ? <Chip tone="success">applied</Chip> : <span className="text-text-muted">{'—'}</span>}</td>
                      <td>
                        <RelTime value={item.created_at} />
                      </td>
                      <td>
                        <span className="flex items-center justify-end gap-2">
                          <button type="button" className="tz-btn" onClick={() => openFromHistory(item.job_id)}>
                            Open
                          </button>
                          <DeleteScanButton
                            compact
                            noun="discovery run"
                            name={item.source_ref || item.job_id}
                            status={item.status}
                            onDelete={() => saasIntakeDiscoveryApi.delete(item.job_id)}
                            invalidate={[['saas-intake-discovery-history', intakeId]]}
                            onDeleted={() => {
                              if (activeJobId === item.job_id) setActiveJobId(null);
                            }}
                          />
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </TableShell>
            ) : (
              <EmptyState icon={History} title="No discovery runs yet." hint="Run a URL or codebase discovery above and it will be listed here." />
            )
          ) : (
            <p className="text-xs text-text-muted">Past discovery runs for this engagement, including what was applied.</p>
          )}
        </Panel>
      ) : null}
    </div>
  );
}
