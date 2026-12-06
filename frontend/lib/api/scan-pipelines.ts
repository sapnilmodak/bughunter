import { apiClient } from './client';
import { tenantConfig } from './tenant';
import { asArray } from '@/lib/utils/asArray';
import type { PipelineGraph } from '@/lib/pipelines/graph';

/** Mirrors siorf/scan_pipeline. */
export interface NodeParamSpec {
  key: string;
  label: string;
  kind: 'string' | 'text' | 'boolean' | 'select' | 'choice' | 'number' | 'file';
  /** For 'choice': which list of /pipelines/options fills it. */
  source?: string;
  default: unknown;
  required?: boolean;
  placeholder?: string;
  options?: string[];
  accept?: string;
}

export interface NodeTypeSpec {
  label: string;
  group: string;
  accepts: string[];
  permission: string | null;
  description: string;
  params: NodeParamSpec[];
}

export type NodeCatalog = Record<string, NodeTypeSpec>;

export interface Pipeline {
  pipeline_id: string;
  name: string;
  graph: PipelineGraph;
  created_by: string;
  created_at: number;
  updated_at: number;
}

export type RunStatus = 'running' | 'completed' | 'failed' | 'cancelled';
export type EditorOptions = Record<string, { value: string; label: string }[]>;
export type NodeStatus = 'pending' | 'running' | 'completed' | 'failed' | 'skipped' | 'cancelled';
export type Verdict = 'passed' | 'failed' | 'inconclusive';

export interface Finding {
  scanner: string;
  severity: string;
  rule: string;
  title: string;
  location: string;
  line: number | null;
  subject: string;
  tier?: string | null;
}

export interface RunNode {
  type: string;
  status: NodeStatus;
  error: string | null;
  started_at?: number;
  finished_at?: number;
  detail: {
    summary?: string;
    items?: Finding[];
    scan_id?: string;
    scan_ids?: string[];
    counts?: Record<string, number>;
    incomplete?: string[];
    verdict?: Verdict;
    breaches?: string[];
    markdown?: string;
    findings?: number;
    input?: number;
    output?: number;
    resolved_ref?: string;
  };
}

export interface PipelineRunSummary {
  run_id: string;
  pipeline_id: string;
  name: string;
  status: RunStatus;
  verdict: Verdict | null;
  error: string | null;
  created_by: string;
  created_at: number;
  updated_at: number;
}

export interface PipelineRun extends PipelineRunSummary {
  graph: PipelineGraph;
  nodes: Record<string, RunNode>;
}

const B = '/pipelines';

export const scanPipelinesApi = {
  nodeTypes: () => apiClient.get<NodeCatalog>(`${B}/node-types`),
  list: () => apiClient.get<Pipeline[]>(B, tenantConfig()).then((r) => asArray<Pipeline>(r)),
  create: (name: string, graph: PipelineGraph) => apiClient.post<Pipeline>(B, { name, graph }, tenantConfig()),
  update: (id: string, name: string, graph: PipelineGraph) =>
    apiClient.put<Pipeline>(`${B}/${id}`, { name, graph }, tenantConfig()),
  remove: (id: string) => apiClient.delete(`${B}/${id}`, tenantConfig()),
  start: (id: string) => apiClient.post<PipelineRun>(`${B}/${id}/runs`, {}, tenantConfig()),
  runs: (id: string) =>
    apiClient.get<PipelineRunSummary[]>(`${B}/${id}/runs`, tenantConfig()).then((r) => asArray<PipelineRunSummary>(r)),
  run: (runId: string) => apiClient.get<PipelineRun>(`${B}/runs/${runId}`, tenantConfig()),
  cancel: (runId: string) => apiClient.post<PipelineRun>(`${B}/runs/${runId}/cancel`, {}, tenantConfig()),
  options: () => apiClient.get<EditorOptions>(`${B}/options`, tenantConfig()),
  preflight: (graph: PipelineGraph) =>
    apiClient.post<{ ok: boolean; problem?: string; code?: number }>(`${B}/preflight`, { graph }, tenantConfig()),
  uploadFile: (file: File, onProgress?: (percent: number) => void) =>
    apiClient.upload<{ file_id: string; original_filename: string; size: number }>(`${B}/files`, file, onProgress),
};
