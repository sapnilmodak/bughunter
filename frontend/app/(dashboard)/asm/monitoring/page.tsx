'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Bell, Check, History, Play, Trash2 } from 'lucide-react';
import { ConsoleHeader } from '@/components/console';
import { asmMonitoringApi, DiffEntry } from '@/lib/api/asm-monitoring';
import { useWorkspace, WorkspaceSelect } from '@/components/features/campaigns/common';
import { useAuthStore } from '@/lib/store/authStore';
import { LegacyAssignment } from '@/components/features/asm/LegacyAssignment';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Callout, Card, Chips, EmptyBlock, ErrorBlock, PanelSkeleton, RelTime, SeverityChip, Tag, errMsg,
} from '@/components/features/analysis-kit';

const INTERVALS = [
  { value: '', label: 'On demand only' },
  { value: '3600', label: 'Every hour' },
  { value: '21600', label: 'Every 6 hours' },
  { value: '86400', label: 'Every day' },
  { value: '604800', label: 'Every week' },
];

function IntervalSelect({ value, onChange, disabled }: { value: string; onChange: (v: string) => void; disabled?: boolean }) {
  const known = INTERVALS.some((i) => i.value === value);
  return (
    <select aria-label="Schedule" value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} style={{ height: 34 }}>
      {INTERVALS.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
      {!known && <option value={value}>Every {value} seconds</option>}
    </select>
  );
}

function DiffList({ title, rows }: { title: string; rows: DiffEntry[] }) {
  if (rows.length === 0) return null;
  return (
    <div>
      <h3 className="tz-card-title">{title} ({rows.length})</h3>
      <div className="an-table-wrap">
        <table className="tz-table is-min-640">
          <thead><tr><th>Asset</th><th>Type</th><th>Severity</th><th>Risk</th><th>Change</th></tr></thead>
          <tbody>
            {rows.map((row) => (
              <tr key={`${row.asset_type}|${row.value}`} className="tz-row-static">
                <td style={{ maxWidth: 320 }}><span className="tz-mono tz-ellipsis" title={row.value}>{row.value}</span></td>
                <td><Tag>{row.asset_type}</Tag></td>
                <td><SeverityChip severity={row.severity} /></td>
                <td>{row.risk_score}</td>
                <td className="tz-muted">
                  {row.changes
                    ? Object.entries(row.changes).map(([field, c]) => `${field}: ${String(c.previous ?? 'none')} -> ${String(c.current ?? 'none')}`).join('; ')
                    : '-'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function AsmMonitoringPage() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const role = useAuthStore((s) => s.user?.role);
  const canManage = role === 'admin' || role === 'operator';
  const { ws, setWs, list, isLoading: wsLoading, error: wsError, refetch: wsRefetch } = useWorkspace();

  const [root, setRoot] = useState('');
  const [newInterval, setNewInterval] = useState('');
  const [selected, setSelected] = useState('');
  const [snapshotId, setSnapshotId] = useState('');
  const [alertStatus, setAlertStatus] = useState('open');
  const [confirmDelete, setConfirmDelete] = useState(false);

  const roots = useQuery({ queryKey: ['asm-mon-roots', ws], queryFn: () => asmMonitoringApi.roots(ws), enabled: Boolean(ws), retry: false });
  const monitors = useQuery({
    queryKey: ['asm-mon-list', ws],
    queryFn: () => asmMonitoringApi.monitors(ws),
    enabled: Boolean(ws),
    retry: false,
    refetchInterval: 30_000,
  });
  const items = monitors.data?.items ?? [];
  const monitor = items.find((m) => m.monitor_id === selected) ?? items[0];
  const active = monitor?.monitor_id ?? '';

  const snapshots = useQuery({
    queryKey: ['asm-mon-snapshots', ws, active, monitor?.last_run],
    queryFn: () => asmMonitoringApi.snapshots(ws, active),
    enabled: Boolean(active),
  });
  const history = snapshots.data?.items ?? [];
  const shownId = history.some((s) => s.snapshot_id === snapshotId) ? snapshotId : history[0]?.snapshot_id ?? '';
  const snapshot = useQuery({
    queryKey: ['asm-mon-snapshot', ws, active, shownId],
    queryFn: () => asmMonitoringApi.snapshot(ws, active, shownId),
    enabled: Boolean(active && shownId),
  });
  const alerts = useQuery({
    queryKey: ['asm-mon-alerts', ws, active, alertStatus, monitor?.last_run],
    queryFn: () => asmMonitoringApi.alerts(ws, { monitor_id: active, status: alertStatus === 'all' ? undefined : alertStatus, limit: 100 }),
    enabled: Boolean(active),
  });

  const refresh = () => {
    ['asm-mon-list', 'asm-mon-snapshots', 'asm-mon-alerts'].forEach((key) => void queryClient.invalidateQueries({ queryKey: [key] }));
  };
  const fail = (fallback: string) => (error: unknown) => addToast(errMsg(error, fallback), 'error');

  const create = useMutation({
    mutationFn: () => asmMonitoringApi.create(ws, root, newInterval ? Number(newInterval) : null),
    onSuccess: (m) => {
      setRoot('');
      setSelected(m.monitor_id);
      addToast('Monitor created. Run it once to record the baseline.', 'success');
      refresh();
    },
    onError: fail('Could not create the monitor'),
  });
  const run = useMutation({
    mutationFn: (id: string) => asmMonitoringApi.run(ws, id),
    onSuccess: (r) => {
      setSnapshotId(r.snapshot_id);
      refresh();
    },
    onError: (error) => {
      fail('Run failed')(error);
      refresh();
    },
  });
  const schedule = useMutation({
    mutationFn: (v: { id: string; interval: string }) => asmMonitoringApi.setSchedule(ws, v.id, v.interval ? Number(v.interval) : null),
    onSuccess: refresh,
    onError: fail('Could not change the schedule'),
  });
  const remove = useMutation({
    mutationFn: (id: string) => asmMonitoringApi.remove(ws, id),
    onSuccess: () => {
      setConfirmDelete(false);
      setSelected('');
      refresh();
    },
    onError: fail('Could not delete the monitor'),
  });
  const acknowledge = useMutation({
    mutationFn: (id: string) => asmMonitoringApi.acknowledge(ws, id),
    onSuccess: refresh,
    onError: fail('Could not acknowledge the alert'),
  });

  const monitored = new Set(items.map((m) => m.root_target));
  const available = (roots.data?.items ?? []).filter((r) => !monitored.has(r.root_target));
  const scheduler = monitors.data?.scheduler;
  const detail = snapshot.data;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Attack Surface Management', 'Change Monitoring']}
        title="Change Monitoring"
        icon={Activity}
        subtitle="Compares what recon has recorded in ASM over time. Monitoring never contacts a target; new data comes only from ASM scans or ingests."
        actions={<><WorkspaceSelect ws={ws} setWs={(w) => { setWs(w); setSelected(''); setRoot(''); setConfirmDelete(false); run.reset(); }} list={list} /><Link href="/asm" className="tz-btn">ASM inventory</Link></>}
      />

      {wsError ? (
        <ErrorBlock title="Could not load workspaces" message={errMsg(wsError, 'Request failed')} onRetry={wsRefetch} />
      ) : !wsLoading && list.length === 0 ? (
        <EmptyBlock icon={Activity} title="No workspace" text="Monitors belong to a workspace. Create or join one first." />
      ) : monitors.isError ? (
        <ErrorBlock title="Could not load monitors" message={errMsg(monitors.error, 'Request failed')} onRetry={() => monitors.refetch()} />
      ) : (
        <>
          {role === 'admin' && <LegacyAssignment key={ws} workspaceId={ws} workspaceName={list.find((w) => w.workspace_id === ws)?.name ?? ''} />}
          {scheduler && !scheduler.running && items.some((m) => m.interval_seconds) && (
            <Callout tone="amber">The schedule loop is not running, so scheduled monitors will not run until an administrator enables it (Schedules page). Run now still works.</Callout>
          )}

          <Card title="New monitor" icon={Activity} sub="Pick a root target that already has recorded ASM data.">
            {roots.isError ? (
              <Callout tone="red">{errMsg(roots.error, 'Could not load ASM root targets')}</Callout>
            ) : !roots.isLoading && available.length === 0 ? (
              <p className="an-hint">No unmonitored root target with ASM data. Run or ingest a recon scan on the ASM page.</p>
            ) : (
              <div className="an-row" style={{ flexWrap: 'wrap' }}>
                <select aria-label="Root target" value={root} onChange={(e) => setRoot(e.target.value)} style={{ height: 34, minWidth: 240 }}>
                  <option value="">Select a root target</option>
                  {available.map((r) => <option key={r.root_target} value={r.root_target}>{r.root_target}</option>)}
                </select>
                <IntervalSelect value={newInterval} onChange={setNewInterval} />
                <button type="button" className="tz-btn" data-tone="primary" disabled={!canManage || !root || create.isPending} onClick={() => create.mutate()}>
                  {create.isPending ? 'Creating...' : 'Create monitor'}
                </button>
                {!canManage && <span className="tz-muted">Requires asm:manage.</span>}
              </div>
            )}
          </Card>

          <Card title="Monitors" icon={Activity} bodyClass="">
            {monitors.isLoading || wsLoading ? (
              <PanelSkeleton rows={3} title={false} />
            ) : items.length === 0 ? (
              <EmptyBlock icon={Activity} title="No monitors in this workspace" />
            ) : (
              <div className="an-table-wrap">
                <table className="tz-table is-min-640">
                  <thead><tr><th>Root target</th><th>Schedule</th><th>Last run</th><th>Next run</th><th>Open alerts</th></tr></thead>
                  <tbody>
                    {items.map((m) => (
                      <tr key={m.monitor_id} className="tz-row" aria-selected={m.monitor_id === active} onClick={() => { setSelected(m.monitor_id); setSnapshotId(''); setConfirmDelete(false); run.reset(); }}>
                        <td><button type="button" className="tz-cell-title tz-mono" style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer', color: m.monitor_id === active ? 'var(--accent)' : 'inherit' }}>{m.root_target}</button></td>
                        <td>{m.interval_seconds ? INTERVALS.find((i) => i.value === String(m.interval_seconds))?.label ?? `Every ${m.interval_seconds} s` : 'On demand'}</td>
                        <td>
                          {m.last_run ? <><RelTime value={m.last_run} seconds /> <span className="tz-muted">{m.last_status}</span></> : <span className="tz-muted">Never</span>}
                          {m.last_detail && <span className="tz-cell-sub">{m.last_detail}</span>}
                        </td>
                        <td>{m.next_run ? new Date(m.next_run * 1000).toLocaleString() : '-'}</td>
                        <td>{m.open_alerts}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          {monitor && (
            <>
              <Card title={monitor.root_target} icon={Play} sub="Run, schedule or delete the selected monitor.">
                <div className="an-form">
                  <div className="an-row" style={{ flexWrap: 'wrap' }}>
                    <button type="button" className="tz-btn" data-tone="primary" disabled={!canManage || run.isPending} onClick={() => run.mutate(active)}>
                      <Play /> {run.isPending ? 'Comparing...' : 'Run now'}
                    </button>
                    <IntervalSelect value={monitor.interval_seconds ? String(monitor.interval_seconds) : ''} disabled={!canManage || schedule.isPending} onChange={(v) => schedule.mutate({ id: active, interval: v })} />
                    <button type="button" className="tz-btn" disabled={!canManage} onClick={() => setConfirmDelete(true)}><Trash2 /> Delete</button>
                  </div>
                  {run.isError && <Callout tone="red">{errMsg(run.error, 'Run failed')}</Callout>}
                  {run.data && run.variables === active && (
                    <Callout tone={run.data.outcome === 'no_new_data' ? 'amber' : 'green'}>
                      {run.data.outcome === 'baseline' && 'Baseline recorded. Later runs are compared against it.'}
                      {run.data.outcome === 'compared' && `Compared with the previous snapshot: ${run.data.alerts_created} alert(s) raised.`}
                      {run.data.outcome === 'no_new_data' && 'ASM has recorded nothing since the previous snapshot, so nothing was added. Run an ASM scan to collect new data.'}
                    </Callout>
                  )}
                  {confirmDelete && (
                    <Callout tone="amber">
                      <div role="alertdialog" aria-label="Confirm delete">
                        <b>Delete this monitor, its snapshots and its alerts?</b> ASM data is not touched.
                        <div className="an-row" style={{ marginTop: 10 }}>
                          <button type="button" className="tz-btn" data-tone="primary" disabled={remove.isPending} onClick={() => remove.mutate(active)}>Confirm delete</button>
                          <button type="button" className="tz-btn" onClick={() => setConfirmDelete(false)}>Cancel</button>
                        </div>
                      </div>
                    </Callout>
                  )}
                </div>
              </Card>

              <Card title="Alerts" icon={Bell} sub={alerts.data ? `${alerts.data.total} matching` : undefined} bodyClass="">
                <div className="tz-toolbar">
                  <Chips label="Status" value={alertStatus} onChange={setAlertStatus} options={['open', 'acknowledged', 'all'].map((s) => ({ id: s, label: s }))} />
                </div>
                {alerts.isLoading ? (
                  <PanelSkeleton rows={3} title={false} />
                ) : alerts.isError ? (
                  <ErrorBlock title="Could not load alerts" message={errMsg(alerts.error, 'Request failed')} onRetry={() => alerts.refetch()} />
                ) : (alerts.data?.items.length ?? 0) === 0 ? (
                  <EmptyBlock icon={Check} title="No alerts to show" />
                ) : (
                  alerts.data!.items.map((alert) => (
                    <div key={alert.alert_id} className="an-item">
                      <div className="an-item-head">
                        <span className="an-item-title">{alert.title}</span>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, flex: 'none' }}>
                          <span className="tz-muted" style={{ fontSize: 12 }}><RelTime value={alert.created_at} seconds /></span>
                          <SeverityChip severity={alert.severity} />
                          {alert.status === 'open' ? (
                            <button type="button" className="tz-icon-btn" title="Acknowledge" aria-label="Acknowledge alert" disabled={!canManage || acknowledge.isPending} onClick={() => acknowledge.mutate(alert.alert_id)}><Check /></button>
                          ) : (
                            <Tag>acknowledged</Tag>
                          )}
                        </span>
                      </div>
                      {alert.detail && <p className="an-item-sub">{alert.detail}</p>}
                    </div>
                  ))
                )}
              </Card>

              <Card title="Snapshot history" icon={History} sub="Newest first. Select one to see its changes.">
                {snapshots.isLoading ? (
                  <PanelSkeleton rows={3} title={false} />
                ) : snapshots.isError ? (
                  <ErrorBlock title="Could not load snapshots" message={errMsg(snapshots.error, 'Request failed')} onRetry={() => snapshots.refetch()} />
                ) : history.length === 0 ? (
                  <EmptyBlock icon={History} title="No snapshot yet" text="Run the monitor to record the baseline." />
                ) : (
                  <div className="an-form">
                    <select aria-label="Snapshot" value={shownId} onChange={(e) => setSnapshotId(e.target.value)} style={{ height: 34, maxWidth: '100%' }}>
                      {history.map((s) => (
                        <option key={s.snapshot_id} value={s.snapshot_id}>
                          #{s.seq} {new Date(s.created_at * 1000).toLocaleString()} (+{s.added_count} / -{s.removed_count} / ~{s.changed_count})
                        </option>
                      ))}
                    </select>
                    {snapshot.isError && <Callout tone="red">{errMsg(snapshot.error, 'Could not load the snapshot')}</Callout>}
                    {detail && (
                      <>
                        <p className="an-hint">
                          ASM data recorded {new Date(detail.source_recorded_at * 1000).toLocaleString()}. {detail.metrics.total_assets} assets, {detail.metrics.services} services, {detail.metrics.high_risk_assets} high or critical, max risk {detail.metrics.max_risk}.
                        </p>
                        {detail.anomalies.status === 'insufficient_history' ? (
                          <Callout>Anomaly check needs {detail.anomalies.required_points} earlier snapshots; this one had {detail.anomalies.history_points}.</Callout>
                        ) : detail.anomalies.findings.length === 0 ? (
                          <Callout tone="green">No unusual figures compared with {detail.anomalies.history_points} earlier snapshots.</Callout>
                        ) : (
                          <Callout tone="amber">
                            {detail.anomalies.findings.map((f) => (
                              <div key={f.metric}>{f.metric.replace(/_/g, ' ')}: {f.current} against a mean of {f.mean} ({f.z_score === null ? 'history was constant' : `z-score ${f.z_score}`})</div>
                            ))}
                          </Callout>
                        )}
                        {detail.seq === 1 ? (
                          <p className="an-hint">This is the baseline, so there is nothing to compare it with.</p>
                        ) : detail.added_count + detail.removed_count + detail.changed_count === 0 ? (
                          <p className="an-hint">No asset changed.</p>
                        ) : (
                          <>
                            {detail.diff.truncated && <Callout tone="amber">Only the first 500 entries of each list are stored.</Callout>}
                            <DiffList title="Added" rows={detail.diff.added} />
                            <DiffList title="Removed" rows={detail.diff.removed} />
                            <DiffList title="Changed" rows={detail.diff.changed} />
                          </>
                        )}
                      </>
                    )}
                  </div>
                )}
              </Card>
            </>
          )}
        </>
      )}
    </div>
  );
}
