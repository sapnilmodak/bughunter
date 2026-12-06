'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useState, useEffect, useMemo } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { purpleTeamApi } from '@/lib/api/purple-team';
import type { ExternalRedTeamLabStatus, RedTeamLabInventoryItem } from '@/lib/api/purple-team';
import { ThreatActorPicker } from '@/components/features/purple-team/ThreatActorPicker';
import { useUIStore } from '@/lib/store/uiStore';
import { formatDate } from '@/lib/utils/formatters';
import { GitBranch, Play, Shield, AlertTriangle, FolderOpen, Copy, Settings2 } from 'lucide-react';
import { asArray } from '@/lib/utils/asArray';
import {
  Callout,
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SearchBox,
  StatusDot,
  StripCell,
  StripSkeleton,
  TableSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

function LabPathRow({ lab, onConfigure }: { lab: ExternalRedTeamLabStatus; onConfigure: () => void }) {
  return (
    <div className="an-stack" style={{ gap: 10 }}>
      {!lab.configured ? (
        <p className="an-hint">
          Optional: store the authorized red-team lab checkout path in SIORF (database). SIORF does not execute code from that directory.
        </p>
      ) : !lab.path_exists ? (
        <Callout tone="amber" icon={AlertTriangle}>
          <b>Path saved but directory not found</b>
          <div style={{ marginTop: 4 }}>
            <code className="an-mono" style={{ overflowWrap: 'anywhere' }}>{lab.resolved_path ?? ''}</code>
          </div>
          {lab.source === 'database' && (
            <div style={{ marginTop: 6 }}>
              If the API runs in Docker, a Windows path like D:\... is not visible inside the container. Set SIORF_RED_TEAM_LAB_ROOT in the API env and mount the lab, or use Configure to save a path that exists in the same filesystem as the API.
            </div>
          )}
        </Callout>
      ) : (
        <p className="an-hint">
          <span style={{ color: 'var(--green)' }}>Lab path:</span>{' '}
          <code className="an-mono" style={{ overflowWrap: 'anywhere' }}>{lab.resolved_path}</code>
          {lab.source === 'environment' && <span> · from server env (SIORF_RED_TEAM_LAB_ROOT)</span>}
          {lab.updated_at != null && lab.updated_at > 0 && (
            <span> · updated {formatDate(typeof lab.updated_at === 'number' && lab.updated_at < 1e12 ? lab.updated_at * 1000 : lab.updated_at)}</span>
          )}
        </p>
      )}
      <div>
        <button type="button" className="tz-btn" onClick={onConfigure}>
          <Settings2 /> Configure lab path…
        </button>
      </div>
    </div>
  );
}

function RedTeamLabInventorySection({ labRoot }: { labRoot: string | null | undefined }) {
  const addToast = useUIStore((s) => s.addToast);
  const [q, setQ] = useState('');
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['purple-team-lab-inventory'],
    queryFn: () => purpleTeamApi.getLabInventory({ limit: 500, max_depth: 4 }),
  });

  const filtered = useMemo(() => {
    const items = data?.ok ? data.items : [];
    if (!q.trim()) return items;
    const s = q.trim().toLowerCase();
    return items.filter((it) => it.path.toLowerCase().includes(s) || it.name.toLowerCase().includes(s) || it.category.toLowerCase().includes(s));
  }, [data, q]);

  const copyRel = (it: RedTeamLabInventoryItem) => {
    void navigator.clipboard.writeText(it.path);
    addToast('Relative path copied', 'success');
  };

  const copyFull = (it: RedTeamLabInventoryItem) => {
    const base = (labRoot || data?.external_red_team_lab?.resolved_path || '').replace(/[/\\]+$/, '');
    const sep = base.includes('\\') ? '\\' : '/';
    const full = base ? `${base}${sep}${it.path.replace(/\//g, sep)}` : it.path;
    void navigator.clipboard.writeText(full);
    addToast('Full path copied (server filesystem)', 'success');
  };

  if (isLoading) {
    return <PanelSkeleton rows={5} minHeight={160} />;
  }

  if (error) {
    return (
      <section className="tz-card">
        <ErrorBlock title="Could not load lab inventory." message={errMsg(error, 'Lab inventory request failed')} onRetry={() => refetch()} />
      </section>
    );
  }

  if (!data?.ok) {
    return (
      <Card title="Red-team lab file index" icon={FolderOpen}>
        <p className="an-hint">
          {data?.message || 'Configure a lab path that exists on the API host (or SIORF_RED_TEAM_LAB_ROOT) to list scripts and docs for reference. Nothing here is executed by SIORF.'}
        </p>
      </Card>
    );
  }

  const hasFull = Boolean(labRoot || data.external_red_team_lab?.resolved_path);

  return (
    <section className="tz-card" style={{ minWidth: 0 }}>
      <header className="tz-card-head">
        <div style={{ minWidth: 0 }}>
          <h2 className="tz-card-title"><FolderOpen /> Red-team lab file index</h2>
          <p className="tz-card-sub">
            Read-only list of .py, .md, .yaml, .js, and similar files under the lab root (depth / count capped on the server). Use this to find modules to run yourself in an authorized environment — SIORF does not run them.
            {data.truncated ? ' · Truncated; narrow folders or increase limits in API if needed.' : null}
          </p>
        </div>
      </header>
      <div className="tz-toolbar">
        <SearchBox value={q} onChange={setQ} placeholder="Filter by path, name, or category…" ariaLabel="Filter lab files" />
        <span className="tz-muted" style={{ fontSize: 12 }}>
          {data.items.length} file(s) · {Object.keys(data.by_category || {}).length} top-level folder(s)
        </span>
      </div>
      {filtered.length === 0 ? (
        <EmptyBlock icon={FolderOpen} title="No files match the filter." />
      ) : (
        <div className="an-table-wrap" style={{ maxHeight: 384 }}>
          <table className="tz-table is-min-640">
            <thead>
              <tr>
                <th>Path</th>
                <th className="tz-num">Size</th>
                <th>Copy</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((it) => (
                <tr key={it.path} className="tz-row-static">
                  <td style={{ maxWidth: 520 }}><span className="tz-mono tz-ellipsis" title={it.path}>{it.path}</span></td>
                  <td className="tz-num" style={{ whiteSpace: 'nowrap' }}>{it.size.toLocaleString()} B</td>
                  <td>
                    <span style={{ display: 'inline-flex', gap: 4 }}>
                      <button type="button" className="tz-btn" onClick={() => copyRel(it)}>
                        <Copy /> rel
                      </button>
                      {hasFull ? (
                        <button type="button" className="tz-btn" onClick={() => copyFull(it)}>
                          <Copy /> full
                        </button>
                      ) : null}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function LabPathModal({
  open,
  initialPath,
  onClose,
  onSave,
  saving,
}: {
  open: boolean;
  initialPath: string;
  onClose: () => void;
  onSave: (path: string, password: string) => void;
  saving: boolean;
}) {
  const [path, setPath] = useState('');
  const [password, setPassword] = useState('');
  const [ack, setAck] = useState(false);

  useEffect(() => {
    if (open) {
      setPath(initialPath);
      setPassword('');
      setAck(false);
    }
  }, [open, initialPath]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, saving, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="lab-path-title"
      style={{ position: 'fixed', inset: 0, zIndex: 100, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: 16, background: 'rgb(0 0 0 / 0.55)' }}
    >
      <section className="tz-card" style={{ maxWidth: 520, width: '100%', maxHeight: '90vh', overflowY: 'auto' }}>
        <div className="tz-card-body an-stack an-form" style={{ gap: 16 }}>
          <Callout tone="amber" icon={AlertTriangle}>
            <b id="lab-path-title">External lab path</b>
            <div style={{ marginTop: 4 }}>
              Only use paths to tooling you are legally authorized to use. SIORF stores this path in the application database and never runs code from it. Misuse can violate law and policy.
            </div>
          </Callout>

          <label className="an-check">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            <span>I understand; I have authorization for this lab workspace.</span>
          </label>

          <label className="tz-field" style={{ marginBottom: 0 }}>
            <span>Absolute path to lab checkout</span>
            <input type="text" className="tz-mono" placeholder="/absolute/path/to/authorized-lab-checkout" value={path} onChange={(e) => setPath(e.target.value)} autoComplete="off" />
          </label>
          <label className="tz-field" style={{ marginBottom: 0 }}>
            <span>Your account password (required)</span>
            <input type="password" placeholder="Current login password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" />
          </label>

          <div className="an-row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="tz-btn" onClick={onClose} disabled={saving}>
              Cancel
            </button>
            <button type="button" className="tz-btn" data-tone="primary" disabled={saving || !ack || !password.trim()} onClick={() => onSave(path.trim(), password)}>
              {saving ? 'Saving…' : 'Save'}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}

export default function PurpleTeamPage() {
  const addToast = useUIStore((s) => s.addToast);
  const queryClient = useQueryClient();
  const [startingId, setStartingId] = useState<string | null>(null);
  const [labModalOpen, setLabModalOpen] = useState(false);

  const { data: flowInfo } = useQuery({
    queryKey: ['purple-team-flow'],
    queryFn: () => purpleTeamApi.getFlow(),
  });

  const labQuery = useQuery({ queryKey: ['purple-team-lab'], queryFn: () => purpleTeamApi.getLab(), retry: false });

  const { data: scenariosData, isLoading: loadingScenarios, error: scenariosError, refetch: refetchScenarios } = useQuery({
    queryKey: ['purple-team-scenarios'],
    queryFn: () => purpleTeamApi.listScenarios(),
  });

  const { data: runsData, isLoading: loadingRuns, error: runsError, refetch: refetchRuns } = useQuery({
    queryKey: ['purple-team-runs'],
    queryFn: () => purpleTeamApi.listRuns(30),
  });

  const saveLab = useMutation({
    mutationFn: ({ path, password }: { path: string; password: string }) =>
      purpleTeamApi.updateLab({ red_team_lab_root: path, password }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['purple-team-flow'] });
      queryClient.invalidateQueries({ queryKey: ['purple-team-lab'] });
      queryClient.invalidateQueries({ queryKey: ['purple-team-lab-inventory'] });
      addToast('Lab path saved', 'success');
      setLabModalOpen(false);
    },
    onError: (err: Error) => {
      addToast(errMsg(err, 'Failed to save lab path'), 'error');
    },
  });

  const startRun = useMutation({
    mutationFn: (scenarioId: string) => purpleTeamApi.createRun(scenarioId),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['purple-team-runs'] });
      addToast('Exercise run created', 'success');
      window.location.href = `/purple-team/runs/${res.run.run_id}`;
    },
    onError: (e: Error) => {
      addToast(e.message || 'Failed to start run', 'error');
    },
    onSettled: () => {
      setStartingId(null);
    },
  });

  const scenarios = asArray<(typeof scenariosData & {})['items'][number]>(scenariosData, 'items');
  const runs = asArray<(typeof runsData & {})['items'][number]>(runsData, 'items');

  const lab = labQuery.data?.external_red_team_lab;
  const initialModalPath = lab?.resolved_path && lab.configured ? lab.resolved_path : '';
  const activeRuns = runs.filter((r) => r.status === 'active' || r.status === 'running').length;

  return (
    <div className="console-stack">
      <LabPathModal
        open={labModalOpen}
        initialPath={initialModalPath}
        saving={saveLab.isPending}
        onClose={() => setLabModalOpen(false)}
        onSave={(path, password) => saveLab.mutate({ path, password })}
      />

      <ConsoleHeader
        crumbs={['Console', 'Purple team exercises']}
        title="Purple team exercises"
        icon={Shield}
        subtitle="MITRE ATT&CK–aligned phased flows. Attach binary analysis per phase, then use the same exploit PoC pipeline as Binary Analysis. No attack execution — orchestration and evidence linking only."
      />
      <StepRibbon
        title="Purple team"
        steps={[
          { label: 'Choose a scenario', hint: 'Built-in or custom adversary playbook' },
          { label: 'Run phases', hint: 'Each phase maps to a scanner or analysis' },
          { label: 'Close the loop', hint: 'Evidence and notes per phase' },
        ]}
      />

      <ThreatActorPicker />

      {loadingScenarios || loadingRuns ? (
        <StripSkeleton cells={4} />
      ) : (
        <div className="tz-strip" aria-label="Purple team summary">
          <StripCell label="Scenarios" sub={`${scenarios.filter((s) => s.is_builtin).length} built-in`}>{scenarios.length}</StripCell>
          <StripCell label="Recent runs">{runs.length}</StripCell>
          <StripCell label="Active runs">
            <span style={activeRuns ? { color: 'var(--accent)' } : undefined}>{activeRuns}</span>
          </StripCell>
          <StripCell label="Lab path" small sub={!lab ? 'status not loaded' : lab.configured ? (lab.path_exists ? 'directory found' : 'directory missing') : 'optional'}>
            <span style={{ color: lab?.configured ? (lab.path_exists ? 'var(--green)' : 'var(--amber)') : undefined }}>{!lab ? 'Unavailable' : lab.configured ? (lab.path_exists ? 'Configured' : 'Not found') : 'Not set'}</span>
          </StripCell>
        </div>
      )}

      <div className="an-split">
        <section className="tz-card" style={{ minWidth: 0 }}>
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><Shield /> Scenario templates</h2>
              <p className="tz-card-sub">{scenarios.length} scenario(s)</p>
            </div>
          </header>
          {loadingScenarios ? (
            <TableSkeleton rows={5} cols={4} />
          ) : scenariosError ? (
            <ErrorBlock title="Could not load scenarios" message={errMsg(scenariosError, 'Failed to load scenarios')} onRetry={() => refetchScenarios()} />
          ) : scenarios.length === 0 ? (
            <EmptyBlock icon={Shield} title="No scenarios available" />
          ) : (
            <div className="an-table-wrap">
              <table className="tz-table is-min-640">
                <thead>
                  <tr>
                    <th>Scenario</th>
                    <th className="tz-num">Phases</th>
                    <th aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {scenarios.map((s) => (
                    <tr key={s.scenario_id} className="tz-row-static">
                      <td style={{ maxWidth: 360 }}>
                        <span className="tz-cell-title tz-ellipsis" title={s.name}>{s.name}</span>
                        <span className="tz-cell-sub" title={s.description}>{s.is_builtin ? 'Built-in · ' : ''}{s.description}</span>
                      </td>
                      <td className="tz-num">{s.phase_count}</td>
                      <td>
                        <span style={{ display: 'inline-flex', gap: 6 }}>
                          <Link href={`/purple-team/scenarios/${encodeURIComponent(s.scenario_id)}`} className="tz-btn">
                            Details
                          </Link>
                          <button
                            type="button"
                            className="tz-btn"
                            data-tone="primary"
                            disabled={startRun.isPending && startingId === s.scenario_id}
                            onClick={() => {
                              setStartingId(s.scenario_id);
                              startRun.mutate(s.scenario_id);
                            }}
                          >
                            <Play /> Start run
                          </button>
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="tz-card" style={{ minWidth: 0 }}>
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><GitBranch /> Recent runs</h2>
              <p className="tz-card-sub">{runs.length} run(s)</p>
            </div>
          </header>
          {loadingRuns ? (
            <TableSkeleton rows={5} cols={3} />
          ) : runsError ? (
            <ErrorBlock title="Could not load runs" message={errMsg(runsError, 'Failed to load runs')} onRetry={() => refetchRuns()} />
          ) : runs.length === 0 ? (
            <EmptyBlock icon={GitBranch} title="No runs yet" text="Start a scenario to create your first exercise run." />
          ) : (
            <div className="an-table-wrap">
              {runs.map((r) => {
                const pct = r.phase_progress.total ? Math.round((r.phase_progress.completed / r.phase_progress.total) * 100) : 0;
                return (
                  <Link key={r.run_id} href={`/purple-team/runs/${r.run_id}`} className="an-item" style={{ display: 'block', textDecoration: 'none' }}>
                    <div className="an-item-head">
                      <span className="an-item-title tz-ellipsis" title={r.title}>{r.title}</span>
                      <StatusDot status={r.status} />
                    </div>
                    <div className="an-progress" style={{ marginTop: 6 }}>
                      <div className="tz-meter" style={{ ['--st' as string]: 'var(--accent)' }}><i style={{ width: `${pct}%` }} /></div>
                      <b style={{ fontSize: 12 }}>{r.phase_progress.completed}/{r.phase_progress.total}</b>
                    </div>
                    <p className="an-item-sub" title={formatDate(r.updated_at)}>
                      Updated <RelTime value={r.updated_at} seconds />
                    </p>
                  </Link>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {flowInfo && (
        <div className="an-stack">
          <Card title="Proper flow (SIORF + optional external lab)" icon={Shield} sub={flowInfo.description}>
            <ol style={{ margin: 0, paddingLeft: 20, listStyle: 'decimal', display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13, color: 'rgb(var(--c-text-2))' }}>
              {asArray<string>(flowInfo.flow_steps).map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--hair)' }}>
              <p className="an-hint" style={{ marginBottom: 10 }}>
                Use the same SIORF scans flow for in-scope assets: set target URL (or IP as URL), and optionally record host IP + MAC for this exercise in the new-scan form.
              </p>
              <Link href="/scans/new" className="tz-btn">
                New scan (optional IP / MAC)
              </Link>
            </div>
          </Card>
        </div>
      )}

      <Card title="External red-team lab" icon={FolderOpen}>
        {labQuery.isLoading ? (
          <p className="an-hint">Checking the lab path…</p>
        ) : labQuery.error || !lab ? (
          <ErrorBlock title="Could not read the lab settings" message={errMsg(labQuery.error, 'No lab configuration reported')} onRetry={() => labQuery.refetch()} />
        ) : (
          <div className="an-stack" style={{ gap: 10 }}>
            <LabPathRow lab={lab} onConfigure={() => setLabModalOpen(true)} />
            <div>
              <button
                type="button"
                className="tz-btn"
                disabled={labQuery.isFetching}
                onClick={() => {
                  void labQuery.refetch();
                  void queryClient.invalidateQueries({ queryKey: ['purple-team-lab-inventory'] });
                }}
              >
                {labQuery.isFetching ? 'Checking…' : 'Re-check directory'}
              </button>
            </div>
          </div>
        )}
      </Card>

      <RedTeamLabInventorySection labRoot={lab?.resolved_path ?? null} />
    </div>
  );
}
