import { apiClient } from './client';

export interface AsmMonitor {
  monitor_id: string;
  workspace_id: string;
  root_target: string;
  interval_seconds: number | null;
  next_run: number | null;
  last_run: number | null;
  last_status: string | null;
  last_detail: string | null;
  open_alerts: number;
}

export interface SchedulerStatus {
  enabled: boolean;
  running: boolean;
  interval_seconds: number | null;
}

export interface AnomalyReport {
  status: 'evaluated' | 'insufficient_history';
  history_points: number;
  required_points: number;
  findings: Array<{ metric: string; current: number; mean: number; stddev: number; z_score: number | null }>;
}

export interface MonitorSnapshot {
  snapshot_id: string;
  seq: number;
  created_at: number;
  source_recorded_at: number;
  asset_count: number;
  added_count: number;
  removed_count: number;
  changed_count: number;
  metrics: Record<string, number>;
  anomalies: AnomalyReport;
}

export interface DiffEntry {
  asset_type: string;
  value: string;
  severity: string;
  risk_score: number;
  changes?: Record<string, { previous: unknown; current: unknown }>;
}

export interface MonitorSnapshotDetail extends MonitorSnapshot {
  diff: { added: DiffEntry[]; removed: DiffEntry[]; changed: DiffEntry[]; truncated?: boolean };
}

export interface MonitorAlert {
  alert_id: string;
  monitor_id: string;
  root_target: string;
  alert_type: string;
  severity: string;
  title: string;
  detail: string | null;
  status: 'open' | 'acknowledged';
  created_at: number;
}

const base = '/asm/monitoring';
const ws = (workspace_id: string, extra?: Record<string, unknown>) => ({ params: { workspace_id, ...extra } });
const one = (id: string) => `${base}/monitors/${encodeURIComponent(id)}`;

export interface LegacyAsmRoot {
  root_target: string;
  assets: number;
  snapshots: number;
  alerts: number;
}

export interface LegacyAsmAssignment {
  workspace_id: string;
  assigned: Array<LegacyAsmRoot & { assets_left: number }>;
}

export const asmMonitoringApi = {
  /** Platform administrators only. */
  legacy: () => apiClient.get<{ items: LegacyAsmRoot[] }>('/asm/legacy'),
  assignLegacy: (workspaceId: string, rootTargets: string[]) =>
    apiClient.post<LegacyAsmAssignment>('/asm/legacy/assign', { workspace_id: workspaceId, root_targets: rootTargets }),
  roots: (w: string) => apiClient.get<{ items: Array<{ root_target: string; last_recorded_at: number }> }>(`${base}/roots`, ws(w)),
  monitors: (w: string) => apiClient.get<{ items: AsmMonitor[]; scheduler: SchedulerStatus }>(`${base}/monitors`, ws(w)),
  create: (w: string, root_target: string, interval_seconds: number | null) =>
    apiClient.post<AsmMonitor>(`${base}/monitors`, { root_target, interval_seconds }, ws(w)),
  setSchedule: (w: string, id: string, interval_seconds: number | null) =>
    apiClient.put<AsmMonitor>(`${one(id)}/schedule`, { interval_seconds }, ws(w)),
  remove: (w: string, id: string) => apiClient.delete(`${one(id)}`, ws(w)),
  run: (w: string, id: string) =>
    apiClient.post<{ outcome: 'baseline' | 'compared' | 'no_new_data'; snapshot_id: string; alerts_created: number }>(
      `${one(id)}/run`,
      {},
      ws(w)
    ),
  snapshots: (w: string, id: string) => apiClient.get<{ items: MonitorSnapshot[] }>(`${one(id)}/snapshots`, ws(w)),
  snapshot: (w: string, id: string, snapshotId: string) =>
    apiClient.get<MonitorSnapshotDetail>(`${one(id)}/snapshots/${encodeURIComponent(snapshotId)}`, ws(w)),
  alerts: (w: string, params: { monitor_id?: string; status?: string; limit?: number }) =>
    apiClient.get<{ items: MonitorAlert[]; total: number }>(`${base}/alerts`, ws(w, params)),
  acknowledge: (w: string, alertId: string) =>
    apiClient.post(`${base}/alerts/${encodeURIComponent(alertId)}/acknowledge`, {}, ws(w)),
};
