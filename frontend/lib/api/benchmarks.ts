import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface BenchmarkDataset {
  dataset_id: string;
  name: string;
  kind: string;
  description: string;
  path: string;
  available: boolean;
}

export interface BenchmarkGate {
  min_precision?: number;
  min_recall?: number;
  min_f1?: number;
  max_false_positive_rate?: number;
  min_evidence_tier?: 'weak' | 'probable' | 'confirmed';
}

export interface BenchmarkMetrics {
  precision?: number;
  recall?: number;
  f1?: number;
  false_positive_rate?: number;
  severity_accuracy?: number;
}

export interface BenchmarkCounts {
  true_positive?: number;
  false_positive?: number;
  false_negative?: number;
  allowed_false_positive?: number;
  weak_suppressed?: number;
  lifecycle_suppressed?: number;
  severity_checked?: number;
  severity_matched?: number;
}

export interface BenchmarkCaseReport {
  case_id: string;
  counts: BenchmarkCounts;
  metrics: BenchmarkMetrics;
  true_positives?: string[];
  false_positives?: Array<Record<string, unknown>>;
  false_negatives?: string[];
  weak_suppressed?: Array<Record<string, unknown>>;
  lifecycle_suppressed?: Array<Record<string, unknown>>;
}

export interface BenchmarkReport {
  benchmark_name: string;
  benchmark_version: string;
  case_count: number;
  gate: BenchmarkGate;
  counts: BenchmarkCounts;
  metrics: BenchmarkMetrics;
  passed: boolean;
  cases: BenchmarkCaseReport[];
}

export interface BenchmarkRun {
  run_id: string;
  dataset_id: string;
  source_label: string;
  status: string;
  passed: boolean;
  gate: BenchmarkGate;
  counts: BenchmarkCounts;
  metrics: BenchmarkMetrics;
  report?: BenchmarkReport;
  created_at: number;
  updated_at: number;
}

export interface BenchmarkSummary {
  total_runs: number;
  passed_runs: number;
  failed_runs: number;
  latest_run?: BenchmarkRun | null;
  best_metrics: BenchmarkMetrics;
  datasets: BenchmarkDataset[];
}

export const benchmarksApi = {
  async datasets(): Promise<BenchmarkDataset[]> {
    return apiClient.get<BenchmarkDataset[]>('/benchmarks/datasets').then((res) => asArray<BenchmarkDataset>(res));
  },

  async summary(): Promise<BenchmarkSummary> {
    return apiClient.get<BenchmarkSummary>('/benchmarks/summary');
  },

  async listRuns(params?: {
    dataset_id?: string;
    passed?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<BenchmarkRun[]> {
    return apiClient.get<BenchmarkRun[]>('/benchmarks/runs', { params }).then((res) => asArray<BenchmarkRun>(res));
  },

  async startRun(data: {
    dataset_id: string;
    source_label?: string;
    gate?: BenchmarkGate;
  }): Promise<BenchmarkRun> {
    return apiClient.post<BenchmarkRun>('/benchmarks/runs', data);
  },

  async importReport(data: {
    dataset_id: string;
    source_label: string;
    report: BenchmarkReport | Record<string, unknown>;
  }): Promise<BenchmarkRun> {
    return apiClient.post<BenchmarkRun>('/benchmarks/runs/import', data);
  },

  async getRun(runId: string): Promise<BenchmarkRun> {
    return apiClient.get<BenchmarkRun>(`/benchmarks/runs/${runId}`);
  },

  async deleteRun(runId: string): Promise<{ status: string; run_id: string }> {
    return apiClient.delete(`/benchmarks/runs/${runId}`);
  },

  exportUrl(runId: string): string {
    return `/api/v1/benchmarks/runs/${runId}/export.json`;
  },
};
