'use client';

import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FlaskConical, GitBranch, Layers, PlusCircle, Search, ShieldAlert, XCircle } from 'lucide-react';
import { ConsoleHeader, Panel, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  digitalTwinSimulationApi,
  DT_SIMULATION_CANCELLABLE_FROM,
  DtScenario,
  DtSimulationComparison,
  DtSimulationJob,
  DtSimulationResults,
  DtSnapshot,
  DtTwin,
} from '@/lib/api/digital-twin';
import {
  Card,
  Callout,
  CodeBlock,
  EmptyBlock,
  ErrorBlock,
  OptionGrid,
  PanelSkeleton,
  RelTime,
  StatusDot,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** Field shapes taken EXACTLY from siorf/reasoning/graph.py::apply_changes and
 *  siorf/identity/analysis.py::apply_changes - one structured input row per op, not a generic JSON box. */
const OP_FIELDS: Record<string, { name: string; label: string; placeholder?: string; list?: boolean }[]> = {
  remove_relationship: [
    { name: 'rel_type', label: 'Relationship type', placeholder: 'e.g. CAN_REACH' },
    { name: 'src', label: 'Source asset ID' },
    { name: 'dst', label: 'Destination asset ID' },
  ],
  patch_finding: [{ name: 'finding_id', label: 'Finding ID' }],
  remove_membership: [
    { name: 'member', label: 'Member (principal key)' },
    { name: 'group', label: 'Group key' },
  ],
  detach_policy: [
    { name: 'principal', label: 'Principal key' },
    { name: 'policy', label: 'Policy name/ID' },
  ],
  remove_trust: [
    { name: 'role', label: 'Role key' },
    { name: 'principal', label: 'Trusted principal key' },
  ],
  remove_edge: [
    { name: 'type', label: 'Edge type' },
    { name: 'src', label: 'Source key' },
    { name: 'dst', label: 'Destination key' },
  ],
  scope_policy: [
    { name: 'policy', label: 'Policy name/ID' },
    { name: 'remove_actions', label: 'Actions to remove (comma-separated)', list: true, placeholder: 's3:GetObject, s3:PutObject' },
  ],
};

interface ChangeRow {
  id: string;
  op: string;
  fields: Record<string, string>;
}

function rowToChange(row: ChangeRow): Record<string, any> {
  const spec = OP_FIELDS[row.op] || [];
  const out: Record<string, any> = { op: row.op };
  for (const f of spec) {
    const raw = row.fields[f.name] || '';
    out[f.name] = f.list ? raw.split(',').map((x) => x.trim()).filter(Boolean) : raw.trim();
  }
  return out;
}

function rowIncomplete(row: ChangeRow): boolean {
  const spec = OP_FIELDS[row.op] || [];
  return spec.some((f) => !((row.fields[f.name] || '').trim()));
}

let rowSeq = 0;

export default function DigitalTwinSimulationsPage() {
  const qc = useQueryClient();
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [scenarioType, setScenarioType] = useState<string | null>(null);
  const [baselineSnapshotId, setBaselineSnapshotId] = useState('');
  const [rows, setRows] = useState<ChangeRow[]>([]);
  const [jobId, setJobId] = useState('');
  const [lookupId, setLookupId] = useState('');
  const [snapshotLabel, setSnapshotLabel] = useState('');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem('ic.ws') || '');
      setTwinId(window.sessionStorage.getItem('dt.twin') || '');
    } catch { /* storage unavailable */ }
  }, []);

  const pickWs = (v: string) => { setWs(v); setTwinId(''); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };
  const pickTwin = (v: string) => { setTwinId(v); setBaselineSnapshotId(''); try { window.sessionStorage.setItem('dt.twin', v); } catch { /* ignore */ } };

  const wsList = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList.data?.workspaces?.length) pickWs(wsList.data.workspaces[0].workspace_id); }, [ws, wsList.data]);

  const twins = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 200 }),
    enabled: Boolean(ws),
  });
  useEffect(() => { if (ws && !twinId && twins.data?.items?.length) pickTwin(twins.data.items[0].twin_id); }, [ws, twinId, twins.data]);

  const scenarios = useQuery({
    queryKey: ['dt', ws, 'scenarios'],
    queryFn: () => digitalTwinSimulationApi.listScenarios(ws),
    enabled: Boolean(ws),
  });

  const snapshots = useQuery({
    queryKey: ['dt', ws, twinId, 'snapshots'],
    queryFn: () => digitalTwinApi.listSnapshots(ws, twinId),
    enabled: Boolean(ws && twinId),
  });

  const createSnapshot = useMutation({
    mutationFn: () => digitalTwinApi.createSnapshot(ws, twinId, snapshotLabel || null),
    onSuccess: () => { setSnapshotLabel(''); qc.invalidateQueries({ queryKey: ['dt', ws, twinId, 'snapshots'] }); },
  });

  const scenario: DtScenario | undefined = scenarios.data?.find((s) => s.scenario_type === scenarioType);

  const createSim = useMutation({
    mutationFn: () =>
      digitalTwinSimulationApi.createSimulation(ws, {
        twin_id: twinId,
        scenario_type: scenarioType as string,
        proposed_changes: rows.map(rowToChange),
        baseline_dt_snapshot_id: baselineSnapshotId,
      }),
    onSuccess: (job) => setJobId(job.job_id),
  });

  const job = useQuery({
    queryKey: ['dt', ws, 'simulation', jobId],
    queryFn: () => digitalTwinSimulationApi.getSimulation(ws, jobId),
    enabled: Boolean(ws && jobId),
  });

  const comparison = useQuery({
    queryKey: ['dt', ws, 'simulation', jobId, 'comparison'],
    queryFn: () => digitalTwinSimulationApi.getSimulationComparison(ws, jobId),
    enabled: Boolean(ws && jobId && job.data?.status && ['completed', 'failed', 'cancelled'].includes(job.data.status)),
  });

  // GET /simulations/{id}/results directly - TwinSimulationService.compare() already embeds exactly
  // this under `before_after`, so this call is deliberately redundant with the comparison above; it's
  // wired in anyway so the raw /results payload (job status/availability/sim_id, before compare()
  // wraps it with scenario_type/baseline refs) is reachable on its own, not only nested.
  const results = useQuery({
    queryKey: ['dt', ws, 'simulation', jobId, 'results'],
    queryFn: () => digitalTwinSimulationApi.getSimulationResults(ws, jobId),
    enabled: Boolean(ws && jobId && job.data?.status && ['completed', 'failed', 'cancelled'].includes(job.data.status)),
  });

  const cancel = useMutation({
    mutationFn: () => digitalTwinSimulationApi.cancelSimulation(ws, jobId),
    onSuccess: () => job.refetch(),
  });

  const canCancel = job.data ? DT_SIMULATION_CANCELLABLE_FROM.has(job.data.status) : false;

  const addRow = (op: string) => setRows((r) => [...r, { id: String(rowSeq++), op, fields: {} }]);
  const removeRow = (id: string) => setRows((r) => r.filter((x) => x.id !== id));
  const setField = (id: string, name: string, value: string) =>
    setRows((r) => r.map((x) => (x.id === id ? { ...x, fields: { ...x.fields, [name]: value } } : x)));

  const canSubmit = Boolean(ws && twinId && scenario?.supported && baselineSnapshotId && rows.length > 0 && !rows.some(rowIncomplete));

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'Simulations']}
        title="What-if Simulation Studio"
        icon={FlaskConical}
        subtitle="Runs a named scenario's proposed changes against a frozen baseline snapshot through the real Attack Path Reasoning engine (ReasoningService.simulate_whatif), on a disposable copy of the graph. The stored baseline is never modified."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => pickWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList.data?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Simulation flow"
        steps={[
          { label: 'Pick scenario', hint: 'Full taxonomy shown, including what is not supported today and why' },
          { label: 'Pick baseline', hint: 'A frozen dt_snapshots row for this twin' },
          { label: 'Propose changes', hint: 'One structured row per apply_changes() op' },
          { label: 'Run', hint: 'Create + run happen in one synchronous call - no separate queue' },
        ]}
      />

      {!ws && <section className="tz-card"><EmptyBlock icon={FlaskConical} title="No workspace selected" text="Pick a workspace above." /></section>}

      {ws && (
        <Card title="Digital twin" icon={Layers} sub="The twin this simulation runs against">
          {twins.isLoading ? (
            <PanelSkeleton rows={2} title={false} />
          ) : !twins.data?.items?.length ? (
            <EmptyBlock icon={Layers} title="No digital twins in this workspace" text="Create one under Digital Twin > Models first." />
          ) : (
            <label className="flex items-center gap-2 text-sm">Twin
              <select aria-label="Digital twin" value={twinId} onChange={(e) => pickTwin(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                {twins.data.items.map((t: DtTwin) => <option key={t.twin_id} value={t.twin_id}>{t.name} ({t.twin_type})</option>)}
              </select>
            </label>
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Scenario taxonomy" icon={ShieldAlert} sub="Every named scenario the spec poses, including the ones this build cannot run and the real reason">
          {scenarios.isLoading && <PanelSkeleton rows={4} />}
          {scenarios.isError && <ErrorBlock title="Could not load scenarios" message={errMsg(scenarios.error, 'Unknown error')} onRetry={() => scenarios.refetch()} />}
          {scenarios.data && (
            <div className="an-stack" style={{ gap: 8 }}>
              {scenarios.data.map((s) => (
                <div key={s.scenario_type} className="an-item" data-sev={s.supported ? undefined : 'low'}>
                  <div className="an-item-head">
                    <button
                      type="button"
                      className="an-item-title"
                      style={{ background: 'none', border: 'none', textAlign: 'left', cursor: s.supported ? 'pointer' : 'not-allowed', color: 'inherit' }}
                      disabled={!s.supported}
                      aria-pressed={scenarioType === s.scenario_type}
                      onClick={() => { setScenarioType(s.scenario_type); setRows([]); }}
                    >
                      {s.scenario_type.replace(/_/g, ' ')}
                    </button>
                    <Tag tone={s.supported ? 'green' : 'red'}>{s.supported ? 'supported' : 'not supported'}</Tag>
                  </div>
                  <p className="an-item-sub">{s.reason}</p>
                  {s.allowed_ops.length > 0 && <p className="an-item-sub" style={{ fontSize: 11 }}>Allowed ops: {s.allowed_ops.join(', ')}</p>}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {ws && twinId && scenario?.supported && (
        <Card title="Baseline snapshot" icon={GitBranch} sub="A frozen dt_snapshots row for this twin - the simulation runs from exactly this graph state">
          {snapshots.isLoading && <PanelSkeleton rows={2} title={false} />}
          {snapshots.isError && <ErrorBlock title="Could not load snapshots" message={errMsg(snapshots.error, 'Unknown error')} onRetry={() => snapshots.refetch()} />}
          {snapshots.data && (
            <>
              {!snapshots.data.length ? (
                <EmptyBlock icon={GitBranch} title="No snapshots yet for this twin" text="Create one below (POST .../snapshots) before running a simulation." />
              ) : (
                <label className="flex items-center gap-2 text-sm">Baseline
                  <select aria-label="Baseline snapshot" value={baselineSnapshotId} onChange={(e) => setBaselineSnapshotId(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                    <option value="">Select a snapshot...</option>
                    {snapshots.data.map((s: DtSnapshot) => (
                      <option key={s.dt_snapshot_id} value={s.dt_snapshot_id}>
                        {s.label || s.dt_snapshot_id.slice(0, 8)} - {s.asset_count} assets, {s.relationship_count} rels
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <div className="flex items-center gap-2" style={{ marginTop: 10 }}>
                <input
                  className="tz-input"
                  placeholder="Optional label for a new snapshot"
                  value={snapshotLabel}
                  onChange={(e) => setSnapshotLabel(e.target.value)}
                  style={{ maxWidth: 280 }}
                />
                <button type="button" className="tz-btn" disabled={createSnapshot.isPending} onClick={() => createSnapshot.mutate()}>
                  <PlusCircle /> {createSnapshot.isPending ? 'Creating...' : 'Create new snapshot now'}
                </button>
              </div>
              {createSnapshot.isError && <p className="tz-muted" style={{ color: 'var(--red, #f87171)' }}>{errMsg(createSnapshot.error, 'Could not create snapshot')}</p>}
            </>
          )}
        </Card>
      )}

      {ws && twinId && scenario?.supported && baselineSnapshotId && (
        <Card title="Proposed changes" icon={PlusCircle} sub={`One structured row per apply_changes() op allowed for '${scenario.scenario_type}'`}>
          <div className="flex flex-wrap gap-2" style={{ marginBottom: 10 }}>
            {scenario.allowed_ops.map((op) => (
              <button key={op} type="button" className="tz-btn" onClick={() => addRow(op)}>+ {op.replace(/_/g, ' ')}</button>
            ))}
          </div>
          {!rows.length && <EmptyBlock icon={PlusCircle} title="No changes added yet" text="Add at least one change row using the buttons above." />}
          <div className="an-stack" style={{ gap: 10 }}>
            {rows.map((row) => (
              <div key={row.id} className="an-item">
                <div className="an-item-head">
                  <span className="an-item-title">{row.op.replace(/_/g, ' ')}</span>
                  <button type="button" className="tz-btn" onClick={() => removeRow(row.id)} aria-label="Remove this change"><XCircle /></button>
                </div>
                <div className="flex flex-wrap gap-2" style={{ marginTop: 6 }}>
                  {(OP_FIELDS[row.op] || []).map((f) => (
                    <label key={f.name} className="flex flex-col gap-1 text-xs text-text-secondary" style={{ minWidth: 180 }}>
                      {f.label}
                      <input
                        className="tz-input"
                        placeholder={f.placeholder}
                        value={row.fields[f.name] || ''}
                        onChange={(e) => setField(row.id, f.name, e.target.value)}
                      />
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 12 }}>
            <button type="button" className="tz-btn" disabled={!canSubmit || createSim.isPending} onClick={() => createSim.mutate()}>
              {createSim.isPending ? 'Running...' : 'Create + run simulation'}
            </button>
            <p className="tz-muted" style={{ fontSize: 11, marginTop: 6 }}>
              This single call creates the job and runs it synchronously end-to-end - there is no separate "run" step in this API surface, so it will never sit in a queued state.
            </p>
            {createSim.isError && <ErrorBlock title="Simulation failed to create/run" message={errMsg(createSim.error, 'Unknown error')} />}
          </div>
        </Card>
      )}

      <Card title="Open an existing simulation" icon={Search} sub="There is no list endpoint for simulation jobs - open one directly by job_id">
        <div className="flex items-center gap-2">
          <input className="tz-input" placeholder="job_id" value={lookupId} onChange={(e) => setLookupId(e.target.value)} style={{ maxWidth: 320 }} />
          <button type="button" className="tz-btn" disabled={!lookupId} onClick={() => setJobId(lookupId)}>Open</button>
        </div>
      </Card>

      {jobId && (
        <Card title={`Simulation ${jobId}`} icon={FlaskConical} sub={job.data ? `Scenario ${job.data.scenario_type}` : undefined}>
          {job.isLoading && <PanelSkeleton rows={4} />}
          {job.isError && <ErrorBlock title="Could not load this simulation" message={errMsg(job.error, 'Unknown error')} onRetry={() => job.refetch()} />}
          {job.data && (
            <>
              <div className="tz-strip" aria-label="Job summary">
                <div className="tz-strip-cell"><span className="tz-muted">Status</span><StatusDot status={job.data.status} /></div>
                <div className="tz-strip-cell"><span className="tz-muted">Baseline snapshot</span><span className="tz-mono">{job.data.baseline_dt_snapshot_id.slice(0, 8)}</span></div>
                <div className="tz-strip-cell"><span className="tz-muted">Created</span><RelTime value={job.data.created_at} seconds /></div>
                <div className="tz-strip-cell"><span className="tz-muted">Finished</span><RelTime value={job.data.finished_at} seconds /></div>
              </div>
              {job.data.error && <Callout tone="red">{job.data.error}</Callout>}
              <div style={{ marginTop: 10 }}>
                <button type="button" className="tz-btn" disabled={!canCancel || cancel.isPending} onClick={() => cancel.mutate()}>
                  {cancel.isPending ? 'Cancelling...' : 'Cancel'}
                </button>
                <p className="tz-muted" style={{ fontSize: 11, marginTop: 4 }}>
                  {canCancel
                    ? 'This job has not finished running yet and can still be cancelled.'
                    : "Cancel is not actionable: run_job executes synchronously in this build, so by the time a job is visible here it has already reached a terminal status ('" + job.data.status + "')."}
                </p>
              </div>

              {comparison.isLoading && <PanelSkeleton rows={3} />}
              {comparison.data && (
                <div style={{ marginTop: 16 }}>
                  <Callout tone="amber">{comparison.data.disclaimer}</Callout>
                  {!comparison.data.before_after.available ? (
                    <EmptyBlock icon={ShieldAlert} title="Results not available" text={comparison.data.before_after.reason || comparison.data.before_after.error || 'This job did not complete successfully.'} />
                  ) : (
                    <>
                      <div className="tz-strip" aria-label="Before / after" style={{ marginTop: 10 }}>
                        <div className="tz-strip-cell"><span className="tz-muted">Paths before</span><b>{comparison.data.before_after.result?.paths_before}</b></div>
                        <div className="tz-strip-cell"><span className="tz-muted">Paths after</span><b>{comparison.data.before_after.result?.paths_after}</b></div>
                        <div className="tz-strip-cell"><span className="tz-muted">Eliminated</span><b>{comparison.data.before_after.result?.eliminated.length ?? 0}</b></div>
                        <div className="tz-strip-cell"><span className="tz-muted">Introduced</span><b>{comparison.data.before_after.result?.introduced.length ?? 0}</b></div>
                      </div>
                      <p className="an-item-sub" style={{ marginTop: 8 }}>{comparison.data.before_after.result?.note}</p>
                      {comparison.data.before_after.result?.applied?.length ? (
                        <>
                          <p className="an-section-title" style={{ marginTop: 8 }}>Changes applied</p>
                          <ul style={{ fontSize: 13, paddingLeft: 18 }}>
                            {comparison.data.before_after.result.applied.map((a, i) => <li key={i}>{a}</li>)}
                          </ul>
                        </>
                      ) : null}
                      {comparison.data.before_after.result?.introduced_summary?.length ? (
                        <>
                          <p className="an-section-title" style={{ marginTop: 8 }}>Newly introduced paths</p>
                          <ul style={{ fontSize: 13, paddingLeft: 18 }}>
                            {comparison.data.before_after.result.introduced_summary.map((p, i) => <li key={i}>{p.goal} ({p.status})</li>)}
                          </ul>
                        </>
                      ) : null}
                      <CodeBlock title="Raw result" code={JSON.stringify(comparison.data.before_after.result, null, 2)} maxHeight={260} />
                    </>
                  )}
                </div>
              )}

              {/* GET /simulations/{id}/results, called directly (not just via comparison's embedded
                  before_after, which is the same payload) so this route has its own real caller. */}
              {results.data?.available && (
                <p className="an-item-sub" style={{ fontSize: 11, marginTop: 8 }}>
                  Raw results record: <span className="tz-mono">sim_id={results.data.sim_id}</span>, analysis <span className="tz-mono">{results.data.result_rs_analysis_id}</span> (fetched via <code>GET /simulations/{'{id}'}/results</code> directly — identical payload to the comparison above's <code>before_after</code>).
                </p>
              )}
            </>
          )}
        </Card>
      )}
    </div>
  );
}
