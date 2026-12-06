import { apiClient } from './client';

export interface CorpusLimits {
  operators: string[];
  max_corpora: number;
  max_items_per_corpus: number;
  max_bytes_per_user: number;
  max_seeds_per_request: number;
  max_seeds_per_run: number;
  max_dictionary_tokens: number;
  max_token_bytes: number;
  max_item_bytes: number;
  max_mutations_per_run: number;
  max_seconds_per_run: number;
}

export interface CorpusSummary {
  corpus_id: string;
  name: string;
  created_at: number;
  updated_at: number;
  seeds: number;
  mutations: number;
  bytes: number;
}

export interface RunStats {
  accepted: number;
  attempts: number;
  duplicates: number;
  oversize_or_empty: number;
  elapsed_seconds: number;
  mutations_per_second: number | null;
  stop_reason: string | null;
}

export interface CorpusRun {
  run_id: string;
  rng_seed: number;
  stored: number;
  created_at: number;
  params: { requested: number; operators: string[]; seeds_used: number };
  stats: RunStats;
}

export interface CorpusDetail extends CorpusSummary {
  runs: CorpusRun[];
}

export interface CorpusItem {
  item_id: string;
  kind: 'seed' | 'mutation';
  operator: string | null;
  sha256: string;
  size: number;
  data_base64: string;
  preview: string;
  preview_truncated: boolean;
  is_text: boolean;
}

export interface CorpusInput {
  data: string;
  encoding: 'text' | 'base64';
}

const base = '/mutation-corpus';
const one = (id: string) => `${base}/corpora/${encodeURIComponent(id)}`;

export const mutationCorpusApi = {
  limits: () => apiClient.get<CorpusLimits>(`${base}/limits`),
  list: () => apiClient.get<{ items: CorpusSummary[] }>(`${base}/corpora`),
  create: (name: string) => apiClient.post<CorpusDetail>(`${base}/corpora`, { name }),
  get: (id: string) => apiClient.get<CorpusDetail>(one(id)),
  remove: (id: string) => apiClient.delete(one(id)),
  addSeeds: (id: string, seeds: CorpusInput[]) =>
    apiClient.post<{ added: number; promoted: number; duplicates: number }>(`${one(id)}/seeds`, { seeds }),
  generate: (id: string, body: { count: number; operators?: string[]; dictionary?: CorpusInput[]; rng_seed?: number }) =>
    apiClient.post<{ run_id: string; rng_seed: number; requested: number; stored: number; stats: RunStats }>(
      `${one(id)}/generate`,
      body
    ),
  items: (id: string, params: { kind?: 'seed' | 'mutation'; limit: number; offset: number }) =>
    apiClient.get<{ items: CorpusItem[]; total: number }>(`${one(id)}/items`, { params }),
  removeItem: (id: string, itemId: string) => apiClient.delete(`${one(id)}/items/${encodeURIComponent(itemId)}`),
  clearMutations: (id: string) => apiClient.delete<{ deleted: number }>(`${one(id)}/mutations`),
  export: (id: string, format: 'jsonl' | 'zip') =>
    apiClient.get<Blob>(`${one(id)}/export`, { params: { format }, responseType: 'blob', timeout: 120000 }),
};
