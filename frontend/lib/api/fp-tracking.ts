import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface FPTrackingRecord {
  id: number;
  test_id: string;
  vuln_class: string;
  expected_result: string;
  last_run_at: number;
  last_actual_result: string;
  matches_expected: boolean;
  proof_status?: string | null;
  run_metadata?: string | null;
}

export interface FPRateSummary {
  vuln_class: string;
  total_runs: number;
  control_runs: number;
  positive_runs: number;
  false_positives: number;
  false_negatives: number;
  mismatches: number;
  /** True false-positive rate: safe controls wrongly flagged / all controls. */
  fp_rate: number;
  /** True false-negative (miss) rate: vulnerable cases missed / all vulnerable cases. */
  fn_rate: number;
  /** Overall disagreement with ground truth / all runs. */
  mismatch_rate: number;
  accuracy: number;
}

export interface LabRunResult {
  labs: Array<{ vuln_class: string; status: string; recorded: number; error?: string }>;
  recorded: number;
}

export const fpTrackingApi = {
  history: (params?: { test_id?: string; vuln_class?: string; limit?: number }) =>
    apiClient.get<FPTrackingRecord[]>('/fp-tracking/history', { params }).then((res) => asArray<FPTrackingRecord>(res)),
  rate: (vulnClass?: string) =>
    apiClient.get<FPRateSummary[]>('/fp-tracking/rate', { params: vulnClass ? { vuln_class: vulnClass } : undefined }).then((res) => asArray<FPRateSummary>(res)),
  run: () => apiClient.post<LabRunResult>('/fp-tracking/run', {}),
};
