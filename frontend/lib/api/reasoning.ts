import { apiClient } from './client';

export type PathStatus = 'VALIDATED' | 'CONDITIONAL' | 'NEEDS_EVIDENCE' | 'INVALIDATED';
export type Precondition = { kind: string; status: 'SATISFIED' | 'UNSATISFIED' | 'CONDITIONAL' | 'UNKNOWN' | 'NOT_EVALUATED'; explanation: string; subject: string };
export type EvidenceState = 'VERIFIED' | 'PARTIALLY_VERIFIED' | 'INFERRED' | 'MISSING' | 'CONTRADICTED' | 'EXPIRED' | 'REJECTED';

export interface RsStep {
  index: number;
  kind: 'network' | 'vuln' | 'pivot' | 'identity' | 'goal';
  rule_id: string;
  techniques: string[];
  label: string;
  state_class: string;
  preconditions: Precondition[];
  evidence_verification: { state: EvidenceState; details: string[]; refs: Record<string, any>[] };
  assumptions: string[];
  mitigations: string[];
}

export interface RsPathSummary {
  path_id: string;
  status: PathStatus;
  level: 'critical' | 'high' | 'medium' | 'low';
  score: number;
  goal_kind: string;
  hops: number;
  review_status: string;
  entry: string;
  goal: string;
  steps: string[];
  assessment: RsAssessment;
}

export interface RsAssessment {
  method: string;
  evidence_confidence: string;
  logical_feasibility: string;
  environmental_applicability: string;
  potential_impact: string;
  uncertainty: { unknown_prerequisites: number; conditional_prerequisites: number; steps_with_weak_evidence: number; assumptions: string[] };
}

export interface RsPath {
  path_key: string;
  path_status: PathStatus;
  entry: { label: string; kind: string | null; applicability: string };
  goal: { label: string; kind: string; severity: string };
  steps: RsStep[];
  assessment: RsAssessment;
  impact: { objective: string; potential: string[]; note: string; severity: string };
  priority: { version: string; score: number; level: string; factors: { factor: string; points: number; why: string }[]; missing_information: string[] };
  exploit_intel_cves: string[];
  review_status: string;
  history: { event: string; detail: any; actor: string; created_at: number }[];
}

export interface RsAnalysis {
  analysis_id: string;
  graph_id: string;
  entry: Record<string, any>;
  ruleset_digest: string;
  engine_version: string;
  status: string;
  created_by: string;
  created_at: number;
  summary: { paths: number; by_status: Record<string, number>; by_level: Record<string, number>; truncated: string[]; nodes_visited: number; elapsed_s: number; entries: number; goals: number; notes: string[]; not_traversable: { rule: string; label: string; why: string[] }[]; intel_sources: Record<string, { available: boolean; records: number; note?: string }>; graph_truncated: string[] };
}

/** GET /analyses/{id} also returns the stored request: goals, limits and the exact rule versions. */
export interface RsAnalysisDetail extends RsAnalysis { goals: Record<string, any>[]; limits: Record<string, number>; rule_ids: [string, number, string][] }
export interface RsReproduction { identical: boolean; paths_stored: number; paths_recomputed: number; changed: string[]; only_stored: string[]; only_recomputed: string[]; graph_digest_verified: boolean; ruleset_digest: string }
export interface RsReverification { checked: number; stale: number; changes: { path_key: string; stale: boolean; changed: { step: number; from: EvidenceState; to: EvidenceState; details: string[] }[] }[] }

export interface RsPlan {
  plan_id: string;
  method: string;
  paths_considered: number;
  actions: { change: Record<string, any>; description: string; paths_removed_if_applied_with_plan: number; paths_covered: string[]; effort_rank: number; verified_effective?: boolean }[];
  manual_actions: { description: string; paths_covered: string[] }[];
  unplanned_paths: string[];
  simulation: { applied: string[]; paths_before: number; paths_after: number; eliminated: string[]; remaining: string[]; new_paths_introduced: string[] } | null;
  caveats: string[];
}

export interface RsSim { sim_id: string; applied: string[]; paths_before: number; paths_after: number; eliminated: string[]; remaining: string[]; introduced: string[]; note: string }
export interface RsRule { rule_id: string; version: number; name: string; status: string; origin: string; technique_ids: string[]; from_state: string; to_state: string; prerequisites: string[]; description: string; proposer?: string; reviewer?: string | null; review_comment?: string | null }
export interface RsTask { task_id: string; kind: string; status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'dead'; attempts: number; max_attempts: number; cancel_requested: number | boolean; created_by: string; created_at: number; started_at: number | null; completed_at: number | null; error: string | null; progress: Record<string, any>; params: Record<string, any>; result: Record<string, any> | null; replayed?: boolean }
export interface RsGraphSnapshot { graph_id: string; reused: boolean; counts: Record<string, number>; truncated: string[] }
export interface RsInvestigation {
  run_id: string; analysis_id: string; total_paths: number;
  findings: { path_id: string; objective: string; status: PathStatus; priority: string; score: number; weakest_evidence: EvidenceState | null; open_questions: string[] }[];
  remediation: { actions: RsPlan['actions']; simulation: RsPlan['simulation'] } | null;
  note: string;
}
export interface RsAiStatus { enabled: boolean; provider: string | null; model: string | null; ready: boolean; reason: string | null }
export interface RsDraftResult { run_id: string; kind: 'ai_generated'; verified: false; model: string | null; accepted: boolean; reason?: string; rule?: Record<string, any>; note: string }
/** Mirrors siorf/reasoning/ai.py TOOLS (the server is the authority and rejects anything else). */
export const RS_TOOLS: { tool: string; permission: string; args: Record<string, string>; doc: string }[] = [
  { tool: 'overview', permission: 'reasoning:read', args: {}, doc: 'Counts and the latest analysis' },
  { tool: 'list_paths', permission: 'reasoning:read', args: { analysis_id: 'str', limit: 'int?' }, doc: 'Highest-priority stored paths of an analysis' },
  { tool: 'get_path', permission: 'reasoning:read', args: { analysis_id: 'str', path_id: 'str' }, doc: 'One stored path with evidence and history' },
  { tool: 'simulate', permission: 'reasoning:analyze', args: { analysis_id: 'str', changes: 'list' }, doc: 'What-if on a COPY of the stored snapshot' },
  { tool: 'remediation_plan', permission: 'reasoning:analyze', args: { analysis_id: 'str' }, doc: 'Verified remediation plan' },
];
export interface RsExplain { kind: 'ai_generated'; verified: false; answer: string; model: string | null; warnings: string[]; disclaimer: string; checks: Record<string, string[]> }

type Q = Record<string, string | number | boolean | undefined>;
const B = '/reasoning';
const w = (workspace_id: string, extra?: Q) => ({ params: { workspace_id, ...extra } });

export const REASONING_PERMISSIONS = { read: 'reasoning:read', analyze: 'reasoning:analyze', review: 'reasoning:review' } as const;

export const reasoningApi = {
  overview: (ws: string) => apiClient.get<{ analyses: number; latest: RsAnalysis | null; rules: { baseline: number; workspace_approved: number }; engine_version: string; priority_version: string }>(`${B}/overview`, w(ws)),
  analyses: (ws: string) => apiClient.get<{ items: RsAnalysis[] }>(`${B}/analyses`, w(ws)),
  analyze: (ws: string, body: { entry: { type: string; id?: string; key?: string }; goals?: { type: string }[]; limits?: Record<string, number> }) => apiClient.post<{ analysis_id: string; paths: number }>(`${B}/analyses`, body, w(ws)),
  graphSnapshot: (ws: string) => apiClient.post<RsGraphSnapshot>(`${B}/graph-snapshots`, {}, w(ws)),
  analyzeBackground: (ws: string, body: { entry: { type: string; id?: string; key?: string }; goals?: { type: string }[]; limits?: Record<string, number>; graph_id?: string; idempotency_key?: string }) => apiClient.post<RsTask>(`${B}/analyses`, { ...body, background: true }, w(ws)),
  analysis: (ws: string, id: string) => apiClient.get<RsAnalysisDetail>(`${B}/analyses/${id}`, w(ws)),
  investigate: (ws: string, id: string, top = 3) => apiClient.post<RsInvestigation>(`${B}/analyses/${id}/investigate`, {}, w(ws, { top })),
  aiStatus: (ws: string) => apiClient.get<RsAiStatus>(`${B}/ai/status`, w(ws)),
  toolCall: (ws: string, tool: string, args: Record<string, any>) => apiClient.post<any>(`${B}/tools/call`, { tool, args }, w(ws)),
  draftRule: (ws: string, description: string) => apiClient.post<RsDraftResult>(`${B}/rules/draft`, { description }, w(ws)),
  tasks: (ws: string, p?: Q) => apiClient.get<{ items: RsTask[] }>(`${B}/tasks`, w(ws, p)),
  task: (ws: string, id: string) => apiClient.get<RsTask>(`${B}/tasks/${id}`, w(ws)),
  cancelTask: (ws: string, id: string) => apiClient.post<RsTask>(`${B}/tasks/${id}/cancel`, {}, w(ws)),
  paths: (ws: string, id: string, p?: Q) => apiClient.get<{ total: number; items: RsPathSummary[] }>(`${B}/analyses/${id}/paths`, w(ws, p)),
  path: (ws: string, id: string, pid: string) => apiClient.get<RsPath>(`${B}/analyses/${id}/paths/${pid}`, w(ws)),
  pathEvidence: (ws: string, id: string, pid: string) => apiClient.get<Blob>(`${B}/analyses/${id}/paths/${pid}/evidence`, { ...w(ws), responseType: 'blob' }),
  pathReport: (ws: string, id: string, pid: string) => apiClient.get<Blob>(`${B}/analyses/${id}/paths/${pid}/report`, { ...w(ws), responseType: 'blob' }),
  review: (ws: string, id: string, pid: string, status: string, comment?: string) => apiClient.post(`${B}/analyses/${id}/paths/${pid}/review`, { status, comment }, w(ws)),
  reproduce: (ws: string, id: string) => apiClient.post<RsReproduction>(`${B}/analyses/${id}/reproduce`, {}, { ...w(ws), timeout: 150_000 }),
  reverify: (ws: string, id: string) => apiClient.post<RsReverification>(`${B}/analyses/${id}/reverify`, {}, { ...w(ws), timeout: 150_000 }),
  plan: (ws: string, id: string) => apiClient.post<RsPlan>(`${B}/analyses/${id}/plan`, {}, w(ws)),
  simulate: (ws: string, id: string, changes: Record<string, any>[]) => apiClient.post<RsSim>(`${B}/analyses/${id}/simulate`, { changes }, w(ws)),
  explain: (ws: string, id: string, pid: string) => apiClient.post<RsExplain>(`${B}/analyses/${id}/paths/${pid}/explain`, {}, w(ws)),
  rules: (ws: string) => apiClient.get<{ baseline: RsRule[]; workspace: RsRule[]; pack: { pack: string; pack_version: number; imported_note: string } }>(`${B}/rules`, w(ws)),
  proposeRule: (ws: string, definition: Record<string, any>) => apiClient.post(`${B}/rules`, { definition }, w(ws)),
  reviewRule: (ws: string, rule_id: string, version: number, decision: string, comment: string) => apiClient.post(`${B}/rules/${rule_id}/versions/${version}/review`, { decision, comment }, w(ws)),
};
