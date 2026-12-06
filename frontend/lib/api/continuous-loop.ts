import { apiClient } from './client';

export interface ContinuousLoopStatus {
  enabled: boolean;
  running: boolean;
  interval_seconds: number;
  airgapped: boolean;
  targets: string[];
  last_run: Record<string, number>;
}

export const continuousLoopApi = {
  status: (): Promise<ContinuousLoopStatus> => apiClient.get('/continuous-loop/status'),

  setEnabled: (enabled: boolean): Promise<ContinuousLoopStatus> =>
    apiClient.post('/continuous-loop/enabled', { enabled }),

  addTarget: (target: string): Promise<ContinuousLoopStatus> =>
    apiClient.post('/continuous-loop/targets', { target }),

  removeTarget: (target: string): Promise<ContinuousLoopStatus> =>
    apiClient.delete(`/continuous-loop/targets/${encodeURIComponent(target)}`),

  scanNow: (target: string): Promise<ContinuousLoopStatus> =>
    apiClient.post(`/continuous-loop/targets/${encodeURIComponent(target)}/scan-now`, {}),
};
