import { apiClient } from './client';

/** siorf/api/routers/batch.py - generic multi-operation endpoint. */
export interface BatchOperation {
  method: 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH';
  /** Full API path, e.g. "/api/v1/scans" (the server replays it against itself). */
  path: string;
  body?: Record<string, unknown> | null;
}

export interface BatchRequest {
  operations: BatchOperation[];
  stop_on_error?: boolean;
}

export interface BatchOperationResult {
  index: number;
  success: boolean;
  /** Present when success: the replayed response. */
  result?: {
    method: string;
    path: string;
    status_code: number;
    success: boolean;
    body: any;
  };
  error?: string;
}

export interface BatchResponse {
  results: BatchOperationResult[];
  success_count: number;
  error_count: number;
}

export type BatchState = 'running' | 'completed' | 'completed_with_errors' | 'failed' | string;

export interface BatchStatus {
  batch_id: string;
  user_id: string;
  status: BatchState;
  operations: BatchOperation[];
  results: BatchOperationResult[] | null;
  success_count: number;
  error_count: number;
  created_at: number | null;
  updated_at: number | null;
}

export interface BatchHistoryItem {
  batch_id: string;
  status: BatchState;
  success_count: number;
  error_count: number;
  created_at: number | null;
  updated_at: number | null;
}

export interface BatchHistory {
  batches: BatchHistoryItem[];
  count: number;
  limit: number;
  offset: number;
}

export const batchApi = {
  /** Runs synchronously: resolves once every operation finished. Note the response carries no batch_id; find it in history. */
  async execute(data: BatchRequest): Promise<BatchResponse> {
    // Each operation can create a scan; allow far longer than the default 30s client timeout.
    return apiClient.post<BatchResponse>('/batch', data, { timeout: 300000 });
  },

  async getStatus(batchId: string): Promise<BatchStatus> {
    return apiClient.get<BatchStatus>(`/batch/status/${encodeURIComponent(batchId)}`);
  },

  async history(params?: { limit?: number; offset?: number }): Promise<BatchHistory> {
    return apiClient.get<BatchHistory>('/batch/history', { params });
  },
};
