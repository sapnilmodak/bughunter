'use client';

import { ConsoleHeader } from '@/components/console';
import { FormEvent, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Play, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { authzDiffApi } from '@/lib/api/authz-diff';
import { AuthzDiffEndpointInput, AuthzDiffRole } from '@/types';
import {
  Callout,
  Card,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  SeverityChip,
  StripCell,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const defaultEndpoint: AuthzDiffEndpointInput = { url: '', method: 'GET', safe_to_mutate: false };
const defaultRole: AuthzDiffRole = { name: '', headers: {} };

function errorMessage(error: unknown): string | null {
  if (!error) return null;
  if (error instanceof Error) return error.message;
  return 'An unexpected error occurred.';
}

function formatTime(value?: number) {
  if (!value) return 'Never';
  return new Date(value * 1000).toLocaleString();
}

function EndpointRow({
  endpoint,
  onChange,
  onRemove,
}: {
  endpoint: AuthzDiffEndpointInput;
  onChange: (next: AuthzDiffEndpointInput) => void;
  onRemove: () => void;
}) {
  return (
    <div className="an-row" style={{ flexWrap: 'wrap', alignItems: 'center', padding: 10, borderRadius: 10, boxShadow: 'inset 0 0 0 1px var(--hair)' }}>
      <input
        placeholder="https://app.example.test/api/reports/1"
        aria-label="Endpoint URL"
        value={endpoint.url}
        onChange={(event) => onChange({ ...endpoint, url: event.target.value })}
        className="grow tz-mono"
        style={{ height: 34, minWidth: 220 }}
      />
      <select
        aria-label="HTTP method"
        value={endpoint.method}
        onChange={(event) => onChange({ ...endpoint, method: event.target.value })}
        style={{ height: 34, width: 96 }}
      >
        {['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((method) => (
          <option key={method} value={method}>
            {method}
          </option>
        ))}
      </select>
      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12.5, color: 'rgb(var(--c-text-2))', cursor: 'pointer' }}>
        <input
          type="checkbox"
          checked={endpoint.safe_to_mutate}
          onChange={(event) => onChange({ ...endpoint, safe_to_mutate: event.target.checked })}
          style={{ accentColor: 'var(--accent)' }}
        />
        Safe to mutate
      </label>
      <button type="button" onClick={onRemove} className="tz-icon-btn" aria-label="Remove endpoint" title="Remove endpoint">
        <Trash2 />
      </button>
    </div>
  );
}

function RoleRow({
  role,
  onChange,
  onRemove,
}: {
  role: AuthzDiffRole;
  onChange: (next: AuthzDiffRole) => void;
  onRemove: () => void;
}) {
  const headersText = Object.entries(role.headers)
    .map(([key, value]) => `${key}: ${value}`)
    .join('\n');

  function updateHeaders(value: string) {
    const headers: Record<string, string> = {};
    for (const line of value.split('\n')) {
      const [key, ...rest] = line.split(':');
      if (key && rest.length) {
        headers[key.trim()] = rest.join(':').trim();
      }
    }
    onChange({ ...role, headers });
  }

  return (
    <div className="an-row" style={{ flexWrap: 'wrap', alignItems: 'flex-start', padding: 10, borderRadius: 10, boxShadow: 'inset 0 0 0 1px var(--hair)' }}>
      <input
        placeholder="role name (e.g. low-privilege)"
        aria-label="Role name"
        value={role.name}
        onChange={(event) => onChange({ ...role, name: event.target.value })}
        style={{ height: 34, width: 200, maxWidth: '100%' }}
      />
      <textarea
        placeholder={'Authorization: Bearer ...\nCookie: session=...'}
        aria-label="Role headers"
        value={headersText}
        onChange={(event) => updateHeaders(event.target.value)}
        rows={2}
        className="grow tz-mono"
        style={{ minWidth: 220, minHeight: 56, resize: 'vertical', fontSize: 12.5 }}
      />
      <button type="button" onClick={onRemove} className="tz-icon-btn" aria-label="Remove role" title="Remove role">
        <Trash2 />
      </button>
    </div>
  );
}

export default function AuthzDiffPage() {
  const queryClient = useQueryClient();
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [lastAction, setLastAction] = useState<string | null>(null);

  const [target, setTarget] = useState('');
  const [endpoints, setEndpoints] = useState<AuthzDiffEndpointInput[]>([{ ...defaultEndpoint }]);
  const [roles, setRoles] = useState<AuthzDiffRole[]>([{ ...defaultRole, name: 'low' }, { ...defaultRole, name: 'high' }]);

  const runsQuery = useQuery({
    queryKey: ['authz-diff', 'runs'],
    queryFn: () => authzDiffApi.listRuns(),
  });

  const runDetailQuery = useQuery({
    queryKey: ['authz-diff', 'run', selectedRunId],
    queryFn: () => authzDiffApi.getRun(selectedRunId as string),
    enabled: Boolean(selectedRunId),
  });

  const runMutation = useMutation({
    mutationFn: () =>
      authzDiffApi.run({
        target,
        endpoints,
        roles,
      }),
    onSuccess: (data) => {
      setLastAction(`Run started: ${data.run_id}`);
      setSelectedRunId(data.run_id);
      queryClient.invalidateQueries({ queryKey: ['authz-diff', 'runs'] });
    },
  });

  const currentError = errorMessage(runMutation.error) || errorMessage(runsQuery.error) || errorMessage(runDetailQuery.error);

  function handleSubmit(event: FormEvent) {
    event.preventDefault();
    runMutation.mutate();
  }

  const runs = runsQuery.data || [];
  const selectedRun = runDetailQuery.data;
  const findings = selectedRun?.findings || [];

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Authz Diff']}
        title="Authorization Differential"
        icon={ShieldAlert}
        subtitle="Replay the same requests as different identities and compare the responses to find broken access control."
      />

      <div className="an-split is-left-aside">
        <section className="tz-card" style={{ minWidth: 0 }}>
          <header className="tz-card-head">
            <div>
              <h2 className="tz-card-title"><ShieldAlert /> Authz diff runs</h2>
              <p className="tz-card-sub">{runs.length} run(s)</p>
            </div>
          </header>
          {runsQuery.isLoading ? (
            <PanelSkeleton rows={5} title={false} />
          ) : runsQuery.error ? (
            <ErrorBlock title="Could not load runs" message={errMsg(runsQuery.error, 'Failed to load runs')} onRetry={() => runsQuery.refetch()} />
          ) : runs.length === 0 ? (
            <EmptyBlock icon={ShieldAlert} title="No runs yet" text="Configure a run on the right to compare identities." />
          ) : (
            <div className="an-table-wrap">
              {runs.map((run) => (
                <button
                  key={run.run_id}
                  type="button"
                  onClick={() => setSelectedRunId(run.run_id)}
                  aria-pressed={selectedRunId === run.run_id}
                  className="an-item"
                  style={{
                    all: 'unset',
                    boxSizing: 'border-box',
                    display: 'block',
                    width: '100%',
                    padding: '11px 14px',
                    borderBottom: '1px solid var(--hair)',
                    cursor: 'pointer',
                    background: selectedRunId === run.run_id ? 'var(--accent-soft)' : undefined,
                  }}
                >
                  <div className="an-item-head">
                    <span className="an-item-title tz-ellipsis" title={run.target}>{run.target}</span>
                    {run.finding_count > 0 ? <Tag tone="amber">{run.finding_count} findings</Tag> : <Tag>0 findings</Tag>}
                  </div>
                  <p className="an-item-sub tz-mono tz-ellipsis" title={run.run_id}>{run.run_id}</p>
                  <p className="an-item-sub" title={formatTime(run.created_at)}>
                    <RelTime value={run.created_at} seconds /> · {run.endpoints_tested} endpoint(s)
                  </p>
                </button>
              ))}
            </div>
          )}
        </section>

        <div className="an-stack">
          {currentError && <Callout tone="red">{currentError}</Callout>}
          {lastAction && <Callout tone="green">{lastAction}</Callout>}

          <Card title="New authorization diff run" icon={Play} sub="The target must be an authorized target.">
            <form onSubmit={handleSubmit} className="an-form" style={{ gap: 20 }}>
              <label className="tz-field">
                <span>Target</span>
                <input
                  required
                  value={target}
                  onChange={(event) => setTarget(event.target.value)}
                  placeholder="https://app.example.test"
                  className="tz-mono"
                />
              </label>

              <div>
                <div className="an-row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
                  <p className="an-section-title" style={{ margin: 0 }}>Endpoints</p>
                  <button type="button" onClick={() => setEndpoints([...endpoints, { ...defaultEndpoint }])} className="tz-btn">
                    <Plus /> Add
                  </button>
                </div>
                <div className="an-stack" style={{ gap: 8 }}>
                  {endpoints.map((endpoint, index) => (
                    <EndpointRow
                      key={index}
                      endpoint={endpoint}
                      onChange={(next) => setEndpoints(endpoints.map((item, i) => (i === index ? next : item)))}
                      onRemove={() => setEndpoints(endpoints.filter((_, i) => i !== index))}
                    />
                  ))}
                  {endpoints.length === 0 && <p className="an-hint">No endpoints. Add at least one to compare.</p>}
                </div>
                <p className="an-hint" style={{ marginTop: 8 }}>
                  Non-GET methods only run when &quot;Safe to mutate&quot; is checked - the engine never mutates without this explicit marker.
                </p>
              </div>

              <div>
                <div className="an-row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
                  <p className="an-section-title" style={{ margin: 0 }}>Role credentials</p>
                  <button type="button" onClick={() => setRoles([...roles, { ...defaultRole }])} className="tz-btn">
                    <Plus /> Add Role
                  </button>
                </div>
                <div className="an-stack" style={{ gap: 8 }}>
                  {roles.map((role, index) => (
                    <RoleRow
                      key={index}
                      role={role}
                      onChange={(next) => setRoles(roles.map((item, i) => (i === index ? next : item)))}
                      onRemove={() => setRoles(roles.filter((_, i) => i !== index))}
                    />
                  ))}
                </div>
              </div>

              <div className="an-row">
                <button type="submit" className="tz-btn" data-tone="primary" style={{ height: 36 }} disabled={runMutation.isPending}>
                  <Play /> {runMutation.isPending ? 'Running...' : 'Run Authorization Diff'}
                </button>
              </div>
            </form>
          </Card>

          {selectedRunId && runDetailQuery.isLoading && <PanelSkeleton rows={6} minHeight={200} />}

          {selectedRun && (
            <>
              <Callout>
                A finding needs two roles to receive comparable successful content that is not a login page. Content that
                is also served without signing in is not reported here, so check missing authentication separately.
                Access a higher role is allowed to have can still be listed: confirm who owns the data.
              </Callout>

              <div className="tz-strip" aria-label="Run summary">
                <StripCell label="Roles">{selectedRun.statistics.roles}</StripCell>
                <StripCell label="Endpoints tested">{selectedRun.statistics.endpoints_tested}</StripCell>
                <StripCell label="Findings">
                  <span style={{ color: selectedRun.statistics.finding_count > 0 ? 'var(--amber)' : 'var(--green)' }}>{selectedRun.statistics.finding_count}</span>
                </StripCell>
                <StripCell label="Methods" small>
                  <span style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
                    {(selectedRun.statistics.methods_tested || []).map((method) => (
                      <span key={method} className="tz-method">{method}</span>
                    ))}
                  </span>
                </StripCell>
              </div>

              <section className="tz-card">
                <header className="tz-card-head">
                  <div style={{ minWidth: 0 }}>
                    <h2 className="tz-card-title">Run results</h2>
                    <p className="tz-card-sub tz-ellipsis" title={selectedRun.target}>{selectedRun.target}</p>
                  </div>
                </header>
                {selectedRun.matrix.length === 0 ? (
                  <EmptyBlock icon={ShieldAlert} title="No matrix rows" text="This run did not record any endpoint responses." />
                ) : (
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-760">
                      <thead>
                        <tr>
                          <th>Endpoint</th>
                          <th>Method</th>
                          <th>Roles</th>
                          <th>Reverted</th>
                        </tr>
                      </thead>
                      <tbody>
                        {selectedRun.matrix.map((row, index) => (
                          <tr key={index} className="tz-row-static">
                            <td style={{ maxWidth: 340 }}><span className="tz-ellipsis tz-mono" title={row.endpoint}>{row.endpoint}</span></td>
                            <td><span className="tz-method">{row.method}</span></td>
                            <td>
                              <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: 4 }}>
                                {row.roles.map((roleEntry) => (
                                  <Tag key={roleEntry.role} tone={roleEntry.auth_loss ? undefined : 'green'} title={roleEntry.body_sample || undefined}>
                                    {roleEntry.role}: {roleEntry.status_code ?? 'no response'}
                                  </Tag>
                                ))}
                              </span>
                            </td>
                            <td>
                              {row.mutation_reverted === undefined ? (
                                <span className="tz-muted">-</span>
                              ) : (
                                <Tag tone={row.mutation_reverted ? 'green' : 'red'}>{row.mutation_reverted ? 'Reverted' : 'Revert failed'}</Tag>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {findings.length > 0 && (
                <section className="tz-card">
                  <header className="tz-card-head">
                    <h2 className="tz-card-title">Findings</h2>
                    <span className="tz-muted" style={{ fontSize: 12 }}>{findings.length}</span>
                  </header>
                  <div className="an-table-wrap">
                    <table className="tz-table is-min-760">
                      <thead>
                        <tr>
                          <th>Vulnerability</th>
                          <th>Endpoint</th>
                          <th>Method</th>
                          <th>Severity</th>
                          <th className="tz-num">Confidence</th>
                        </tr>
                      </thead>
                      <tbody>
                        {findings.map((f, i) => (
                          <tr key={i} className="tz-row-static">
                            <td style={{ maxWidth: 260 }}><span className="tz-ellipsis tz-cell-title" title={f.vulnerability}>{f.vulnerability}</span></td>
                            <td style={{ maxWidth: 320 }}><span className="tz-ellipsis tz-mono" title={f.endpoint}>{f.endpoint}</span></td>
                            <td><span className="tz-method">{f.method}</span></td>
                            <td><SeverityChip severity={f.severity} /></td>
                            <td className="tz-num">{typeof f.confidence === 'number' ? `${Math.round(f.confidence <= 1 ? f.confidence * 100 : f.confidence)}%` : '-'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
