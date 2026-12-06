'use client';

import { ConsoleHeader } from '@/components/console';
import { useParams } from 'next/navigation';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { purpleTeamApi } from '@/lib/api/purple-team';
import { campaignsApi } from '@/lib/api/campaigns';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { useUIStore } from '@/lib/store/uiStore';
import { formatDate } from '@/lib/utils/formatters';
import { ArrowLeft, ExternalLink, GitBranch, Play } from 'lucide-react';
import { useState, useEffect } from 'react';
import {
  Callout,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  StatusDot,
  StripCell,
  StripSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';
import { PhaseExecution, PhaseExploit } from '@/components/features/purple-team/PhaseTools';

export default function PurpleTeamRunDetailPage() {
  const params = useParams();
  const runId = typeof params.id === 'string' ? params.id : '';
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [drafts, setDrafts] = useState<Record<string, { analysis_id: string; notes: string }>>({});

  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['purple-team-run', runId],
    queryFn: () => purpleTeamApi.getRun(runId),
    enabled: !!runId,
    refetchInterval: 5000,
  });

  const updatePhase = useMutation({
    mutationFn: ({
      phaseId,
      body,
    }: {
      phaseId: string;
      body: { analysis_id?: string; status?: string; notes?: string };
    }) => purpleTeamApi.updatePhase(runId, phaseId, body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['purple-team-run', runId] });
      addToast('Phase updated', 'success');
    },
    onError: (e: Error) => addToast(errMsg(e, 'Update failed'), 'error'),
  });

  const patchStatus = useMutation({
    mutationFn: (status: 'active' | 'completed' | 'cancelled') =>
      purpleTeamApi.patchRunStatus(runId, status),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['purple-team-run', runId] });
      queryClient.invalidateQueries({ queryKey: ['purple-team-runs'] });
      addToast('Run status updated', 'success');
    },
    onError: (e: Error) => addToast(e.message || 'Failed', 'error'),
  });

  const [executeTargets, setExecuteTargets] = useState<Record<string, string>>({});

  const { ws, setWs, list: workspaces } = useWorkspace();
  const [campaignId, setCampaignId] = useState('');
  // A run that belongs to a workspace can only be authorized by a campaign of that workspace.
  const runWs = data?.run?.workspace_id;
  const campaignWs = runWs || ws;
  const campaigns = useQuery({
    queryKey: ['purple-team-campaigns', campaignWs],
    queryFn: () => campaignsApi.list(campaignWs, 'active'),
    enabled: !!campaignWs,
    retry: false,
  });

  const executePhase = useMutation({
    mutationFn: ({ phaseId, target }: { phaseId: string; target: string }) =>
      purpleTeamApi.executePhase(runId, phaseId, {
        target,
        ...(campaignId ? { workspace_id: campaignWs, campaign_id: campaignId } : {}),
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['purple-team-run', runId] });
      addToast('Phase execution started', 'success');
    },
    onError: (e: Error) => addToast(errMsg(e, 'Execution failed to start'), 'error'),
  });

  const run = data?.run;
  const scenario = run?.scenario;
  const phases = scenario?.phases || [];

  useEffect(() => {
    if (!run?.phases_state) return;
    const next: Record<string, { analysis_id: string; notes: string }> = {};
    for (const ps of run.phases_state) {
      next[ps.phase_id] = {
        analysis_id: ps.analysis_id || '',
        notes: (ps.notes as string) || '',
      };
    }
    setDrafts(next);
  }, [run?.run_id, run?.phases_state]);

  const done = run ? run.phases_state.filter((p) => p.status === 'completed').length : 0;
  const pct = phases.length ? Math.round((done / phases.length) * 100) : 0;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Purple Team', 'Run']}
        title={run?.title || 'Run'}
        icon={GitBranch}
        subtitle={<>{scenario?.name} · {run?.status} · updated {run ? formatDate(run.updated_at) : ''}</>}
        actions={
          <>
            <Link href="/purple-team" className="tz-btn" aria-label="Back to purple team">
              <ArrowLeft /> Back
            </Link>
            <button type="button" className="tz-btn" data-tone="primary" disabled={patchStatus.isPending || !run} onClick={() => patchStatus.mutate('completed')}>
              Mark complete
            </button>
            <button type="button" className="tz-btn" data-tone="danger" disabled={patchStatus.isPending || !run} onClick={() => patchStatus.mutate('cancelled')}>
              Cancel run
            </button>
          </>
        }
      />

      {isLoading ? (
        <>
          <StripSkeleton cells={4} />
          <PanelSkeleton rows={5} minHeight={200} />
          <PanelSkeleton rows={5} minHeight={200} />
        </>
      ) : error ? (
        <section className="tz-card">
          <ErrorBlock title="Could not load run" message={errMsg(error, 'Failed to load run')} onRetry={() => refetch()} />
        </section>
      ) : !run ? (
        <section className="tz-card">
          <EmptyBlock icon={GitBranch} title="Run not found" />
        </section>
      ) : (
        <>
          <div className="tz-strip" aria-label="Run summary">
            <StripCell label="Status" small><StatusDot status={run.status} /></StripCell>
            <StripCell label="Scenario" small>
              <span className="tz-ellipsis" title={scenario?.name}>{scenario?.name || run.scenario_id}</span>
            </StripCell>
            <StripCell label="Progress" sub={`${done} of ${phases.length} phases complete`}>
              <span className="an-progress" style={{ gap: 10 }}>
                <span style={{ fontSize: 20 }}>{pct}%</span>
                <span className="tz-meter" style={{ ['--st' as string]: 'var(--accent)', maxWidth: 120 }}><i style={{ width: `${pct}%` }} /></span>
              </span>
            </StripCell>
            <StripCell label="Updated" small><RelTime value={run.updated_at} seconds /></StripCell>
          </div>

          {phases.length === 0 && (
            <section className="tz-card">
              <EmptyBlock icon={GitBranch} title="No phases in this scenario" />
            </section>
          )}

          {phases.some((p) => p.execution_kind && p.execution_kind !== 'manual') && (
            <section className="tz-card">
              <div className="tz-card-body an-row">
                {!runWs && workspaces.length > 0 && (
                  <WorkspaceSelect ws={ws} setWs={(w) => { setWs(w); setCampaignId(''); }} list={workspaces} />
                )}
                <label className="tz-field" style={{ marginBottom: 0 }}>
                  <span>Authorizing campaign</span>
                  <select aria-label="Authorizing campaign" value={campaignId} onChange={(e) => setCampaignId(e.target.value)}>
                    <option value="">None</option>
                    {(campaigns.data?.items ?? []).map((c) => (
                      <option key={c.campaign_id} value={c.campaign_id}>{c.name}</option>
                    ))}
                  </select>
                </label>
                <p className="an-hint">Only active campaigns are listed. Required when this deployment enforces campaigns for scans.</p>
              </div>
            </section>
          )}

          <div className="an-stack">
            {phases.map((def, idx) => {
              const state = run.phases_state.find((p) => p.phase_id === def.phase_id);
              const st = state?.status || 'pending';
              const analysisId = state?.analysis_id;
              const draft = drafts[def.phase_id] || {
                analysis_id: analysisId || '',
                notes: state?.notes || '',
              };
              const isAuto = def.execution_kind && def.execution_kind !== 'manual';

              return (
                <section key={def.phase_id} className="tz-card">
                  <header className="tz-card-head">
                    <div style={{ minWidth: 0 }}>
                      <h3 className="tz-card-title">{idx + 1}. {def.title}</h3>
                      <p className="tz-card-sub">
                        {def.mitre_tactic_id}
                        {def.mitre_technique_id ? ` · ${def.mitre_technique_id}` : ''} · suggested profile: {def.recommended_analysis_profile}
                      </p>
                    </div>
                    <StatusDot status={st} />
                  </header>
                  <div className="tz-card-body">
                    <div className="an-split is-wide-aside" style={{ gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 380px)' }}>
                      <div className="an-stack an-form" style={{ gap: 10 }}>
                        <p className="tz-lead">{def.description}</p>
                        {isAuto && (
                          <div className="an-row">
                            <Tag tone="accent">auto: {def.execution_kind}</Tag>
                            {state?.execution_status && state.execution_status !== 'not_started' && (
                              <Tag tone={state.execution_status === 'succeeded' ? 'green' : state.execution_status === 'running' ? 'amber' : 'red'}>
                                execution: {state.execution_status}
                              </Tag>
                            )}
                          </div>
                        )}
                        {state?.last_error && <Callout tone="red">{state.last_error}</Callout>}
                        {isAuto && def.execution_kind !== 'exploit_poc' && def.execution_kind !== 'binary_exploit_dev' && (
                          <div className="an-row">
                            <input
                              className="grow"
                              style={{ height: 34, minWidth: 200 }}
                              placeholder="Authorized target (domain/URL)"
                              aria-label="Authorized target"
                              value={executeTargets[def.phase_id] || state?.execution_target || ''}
                              onChange={(e) => setExecuteTargets((t) => ({ ...t, [def.phase_id]: e.target.value }))}
                            />
                            <button
                              type="button"
                              className="tz-btn"
                              disabled={executePhase.isPending || state?.execution_status === 'running' || !(executeTargets[def.phase_id] || '').trim()}
                              onClick={() =>
                                executePhase.mutate({
                                  phaseId: def.phase_id,
                                  target: (executeTargets[def.phase_id] || '').trim(),
                                })
                              }
                            >
                              <Play /> {state?.execution_status === 'running' ? 'Running…' : 'Run Phase'}
                            </button>
                          </div>
                        )}
                        {isAuto && def.execution_kind !== 'binary_exploit_dev' && (
                          <PhaseExecution runId={runId} phaseId={def.phase_id} running={state?.execution_status === 'running'} />
                        )}
                        {analysisId ? (
                          <PhaseExploit key={analysisId} runId={runId} phaseId={def.phase_id} analysisId={analysisId} />
                        ) : def.execution_kind === 'binary_exploit_dev' ? (
                          <p className="an-hint">Link a binary analysis to this phase to generate a PoC from one of its confirmed findings.</p>
                        ) : null}
                        {state?.exploit_ids && state.exploit_ids.length > 0 && (
                          <p className="an-hint">Linked PoCs: {state.exploit_ids.join(', ')} (see Binary Analysis exploits)</p>
                        )}
                      </div>

                      <div className="an-form" style={{ gap: 10 }}>
                        <label className="tz-field" style={{ marginBottom: 0 }}>
                          <span>Binary analysis ID</span>
                          <input
                            className="tz-mono"
                            placeholder="Paste analysis_id from Binary Analysis"
                            value={draft.analysis_id}
                            onChange={(e) => setDrafts((d) => ({ ...d, [def.phase_id]: { ...draft, analysis_id: e.target.value } }))}
                          />
                        </label>
                        <label className="tz-field" style={{ marginBottom: 0 }}>
                          <span>Notes</span>
                          <input
                            placeholder="Optional"
                            value={draft.notes}
                            onChange={(e) => setDrafts((d) => ({ ...d, [def.phase_id]: { ...draft, notes: e.target.value } }))}
                          />
                        </label>
                        <div className="an-row">
                          <button
                            type="button"
                            className="tz-btn"
                            data-tone="primary"
                            disabled={updatePhase.isPending || !draft.analysis_id.trim()}
                            onClick={() =>
                              updatePhase.mutate({
                                phaseId: def.phase_id,
                                body: { analysis_id: draft.analysis_id.trim(), status: 'in_progress', notes: draft.notes || undefined },
                              })
                            }
                          >
                            Save link
                          </button>
                          <button
                            type="button"
                            className="tz-btn"
                            disabled={updatePhase.isPending || !draft.analysis_id.trim()}
                            onClick={() =>
                              updatePhase.mutate({
                                phaseId: def.phase_id,
                                body: { analysis_id: draft.analysis_id.trim(), status: 'completed', notes: draft.notes || undefined },
                              })
                            }
                          >
                            Mark phase done
                          </button>
                          {analysisId && (
                            <Link href={`/binary-analysis/${analysisId}`} className="tz-btn">
                              <ExternalLink /> Open analysis
                            </Link>
                          )}
                          {analysisId && (
                            <Link href={`/binary-analysis/${analysisId}/exploits`} className="tz-btn">
                              Exploit PoCs
                            </Link>
                          )}
                        </div>
                      </div>
                    </div>
                  </div>
                </section>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
