import { apiClient } from './client';
import type { ExploitGenerationPayload } from '@/types/binary-analysis';
import type {
  PurpleTeamPhaseExecutionStatusResponse,
  PurpleTeamRunDetail,
  PurpleTeamRunSummary,
  PurpleTeamScenarioDetail,
  PurpleTeamScenarioSummary,
} from '@/types/purple-team';

export interface ExternalRedTeamLabStatus {
  source: string;
  configured: boolean;
  path_exists: boolean;
  resolved_path: string | null;
  updated_at?: number | null;
}

export interface PurpleTeamFlowResponse {
  siorf_flow_required: boolean;
  description: string;
  flow_steps: string[];
  external_red_team_lab: ExternalRedTeamLabStatus;
}

export interface RedTeamLabInventoryItem {
  path: string;
  name: string;
  size: number;
  category: string;
}

export interface RedTeamLabInventoryResponse {
  ok: boolean;
  message?: string;
  items: RedTeamLabInventoryItem[];
  by_category: Record<string, RedTeamLabInventoryItem[]>;
  truncated: boolean;
  limits: { max_depth: number; max_items: number };
  external_red_team_lab: ExternalRedTeamLabStatus;
}

export const purpleTeamApi = {
  async getFlow(): Promise<PurpleTeamFlowResponse> {
    return apiClient.get('/purple-team/flow');
  },

  async getLabInventory(params?: { limit?: number; max_depth?: number }): Promise<RedTeamLabInventoryResponse> {
    return apiClient.get('/purple-team/lab-inventory', {
      params: {
        limit: params?.limit,
        max_depth: params?.max_depth,
      },
    });
  },

  async getLab(): Promise<{ external_red_team_lab: ExternalRedTeamLabStatus }> {
    return apiClient.get('/purple-team/lab');
  },

  async updateLab(body: {
    red_team_lab_root: string;
    password: string;
  }): Promise<{ status: string; external_red_team_lab: ExternalRedTeamLabStatus }> {
    return apiClient.put('/purple-team/lab', body);
  },

  async listScenarios(): Promise<{ items: PurpleTeamScenarioSummary[]; total: number }> {
    return apiClient.get('/purple-team/scenarios');
  },

  async getScenario(scenarioId: string): Promise<{ scenario: PurpleTeamScenarioDetail }> {
    return apiClient.get(`/purple-team/scenarios/${encodeURIComponent(scenarioId)}`);
  },

  async createRun(scenarioId: string, title?: string): Promise<{ run: PurpleTeamRunDetail }> {
    return apiClient.post('/purple-team/runs', { scenario_id: scenarioId, title });
  },

  async listRuns(limit = 50): Promise<{ items: PurpleTeamRunSummary[]; total: number }> {
    return apiClient.get('/purple-team/runs', { params: { limit } });
  },

  async getRun(runId: string): Promise<{ run: PurpleTeamRunDetail }> {
    return apiClient.get(`/purple-team/runs/${encodeURIComponent(runId)}`);
  },

  async updatePhase(
    runId: string,
    phaseId: string,
    body: { analysis_id?: string; status?: string; notes?: string }
  ): Promise<{ run: PurpleTeamRunDetail }> {
    return apiClient.patch(
      `/purple-team/runs/${encodeURIComponent(runId)}/phases/${encodeURIComponent(phaseId)}`,
      body
    );
  },

  async patchRunStatus(
    runId: string,
    status: 'active' | 'completed' | 'cancelled'
  ): Promise<{ run: PurpleTeamRunDetail }> {
    return apiClient.patch(`/purple-team/runs/${encodeURIComponent(runId)}/status`, { status });
  },

  /** Same payload as binary-analysis exploit; links PoC to phase + analysis. */
  async generatePhaseExploit(
    runId: string,
    phaseId: string,
    payload: ExploitGenerationPayload
  ): Promise<{
    status: string;
    exploit_id: string;
    analysis_id: string;
    run: PurpleTeamRunDetail;
  }> {
    return apiClient.post(
      `/purple-team/runs/${encodeURIComponent(runId)}/phases/${encodeURIComponent(phaseId)}/exploit`,
      payload
    );
  },

  /**
   * Starts automated execution of a phase against an authorized target via
   * the engine mapped to its execution_kind. exploit_poc phases require
   * edb_id + confirm_token from a prior POST /poc/{edb_id}/preview call.
   * Returns immediately with status "started"; poll getPhaseExecutionStatus.
   */
  async executePhase(
    runId: string,
    phaseId: string,
    body: { target: string; edb_id?: string; confirm_token?: string; workspace_id?: string; campaign_id?: string }
  ): Promise<{ status: string; run: PurpleTeamRunDetail }> {
    return apiClient.post(
      `/purple-team/runs/${encodeURIComponent(runId)}/phases/${encodeURIComponent(phaseId)}/execute`,
      body
    );
  },

  async getPhaseExecutionStatus(
    runId: string,
    phaseId: string
  ): Promise<PurpleTeamPhaseExecutionStatusResponse> {
    return apiClient.get(
      `/purple-team/runs/${encodeURIComponent(runId)}/phases/${encodeURIComponent(phaseId)}/execution`
    );
  },

  // --- ATT&CK group emulation (siorf/purple_team/group_scenarios.py) ---
  async listGroups(): Promise<{ items: AttackGroupSummary[]; total: number }> {
    return apiClient.get('/purple-team/groups');
  },

  async getGroupCoverage(groupId: string): Promise<AttackGroupCoverage> {
    return apiClient.get(`/purple-team/groups/${encodeURIComponent(groupId)}/coverage`);
  },

  async generateScenarioFromGroup(
    groupId: string
  ): Promise<{ status: string; scenario: PurpleTeamScenarioDetail; generated_from: Record<string, unknown> }> {
    return apiClient.post(`/purple-team/groups/${encodeURIComponent(groupId)}/scenario`, {});
  },

  async getGroupDetections(groupId: string): Promise<AttackGroupDetectionPack> {
    return apiClient.get(`/purple-team/groups/${encodeURIComponent(groupId)}/detections`);
  },

  async getGroupBusinessImpact(groupId: string): Promise<AttackGroupBusinessImpact> {
    return apiClient.get(`/purple-team/groups/${encodeURIComponent(groupId)}/business-impact`);
  },

  async getGroupNavigatorLayer(groupId: string): Promise<Record<string, unknown>> {
    return apiClient.get(`/purple-team/groups/${encodeURIComponent(groupId)}/navigator`);
  },

  async getCoverageNavigatorLayer(): Promise<Record<string, unknown>> {
    return apiClient.get('/purple-team/navigator/coverage');
  },

  async getGroupDetectionGaps(groupId: string): Promise<Record<string, unknown>> {
    return apiClient.get(`/purple-team/groups/${encodeURIComponent(groupId)}/detection-gaps`);
  },

  async getShellcodeCapabilities(): Promise<ShellcodeCapabilities> {
    return apiClient.get('/purple-team/shellcode-capabilities');
  },

  async syncAttackGroups(): Promise<{ status: string; group_count: number; cache_path?: string }> {
    return apiClient.post('/purple-team/groups/sync', {});
  },

  async generateShellcode(analysisId: string, body: ShellcodeGenerationRequest): Promise<ShellcodeGenerationResult> {
    return apiClient.post(`/purple-team/analyses/${encodeURIComponent(analysisId)}/shellcode`, body);
  },

  async deepAnalyzeSource(body: { source: string; language: string; fuzz: boolean; poc_input?: string }): Promise<DeepAnalysisResult> {
    return apiClient.post('/purple-team/deep-analysis/source', body);
  },

  async deepAnalyzeExisting(analysisId: string): Promise<DeepAnalysisResult> {
    return apiClient.get(`/purple-team/deep-analysis/${encodeURIComponent(analysisId)}`);
  },
};

export interface DeepFinding {
  type: string | null;
  overflow_class: 'stack' | 'heap' | 'other';
  severity: string | null;
  tier: string | null;
  cwe: string | null;
  symbol: string | null;
  address: number | null;
  description: string | null;
  source: string | null;
}

export interface DeepDump {
  signal: string | null;
  crash_kind: string | null;
  stack_hash: string | null;
  overflow_class: string;
  frames: Record<string, unknown>[];
  text: string;
}

export interface DeepAnalysisResult {
  input_kind: 'binary' | 'source';
  binary: string | null;
  compiler: { ok: boolean; stderr: string; compiler: string | null; binary_path?: string | null } | null;
  sandbox_available: boolean;
  summary: { total_findings: number; stack: number; heap: number; confirmed: number; dynamic_ran: boolean };
  findings: DeepFinding[];
  overflow_findings: DeepFinding[];
  dumps: DeepDump[];
  exploit: Record<string, unknown> | null;
}

export interface ShellcodeGenerationRequest {
  type: string;
  address: number | string;
  severity: string;
  description: string;
  evidence?: { architecture?: string; platform?: string; [k: string]: unknown };
}

export interface ShellcodeGenerationResult {
  status: string;
  exploit_id: string;
  analysis_id: string;
  exploit: Record<string, unknown>;
}

export interface AttackGroupSummary {
  group_id: string;
  name: string;
  aliases: string[];
  technique_count: number;
  auto_executable: number;
  manual_only: number;
  tactics_covered: string[];
  software_count: number;
}

export interface AttackGroupCoverageTactic {
  tactic: string;
  tactic_id: string | null;
  total: number;
  auto: number;
  manual: number;
}

export interface AttackGroupCoverage {
  group_id: string;
  name: string;
  technique_count: number;
  auto_executable: number;
  manual_only: number;
  techniques_with_mitigations: number;
  techniques_with_detection: number;
  software_count: number;
  software: AttackGroupSoftware[];
  by_tactic: AttackGroupCoverageTactic[];
}

export interface AttackGroupDetectionItem {
  technique_id: string;
  name: string;
  sigma: string;
  yara: string;
}

export interface AttackGroupDetectionPack {
  group_id: string;
  name: string;
  count: number;
  note: string;
  items: AttackGroupDetectionItem[];
}

export interface AttackGroupSoftware {
  software_id: string;
  name: string;
  type: string;
}

export interface BusinessImpactCategory {
  key: string;
  label: string;
  why: string;
  technique_count: number;
  example_techniques: { technique_id: string; name: string }[];
}

export interface AttackGroupBusinessImpact {
  group_id: string;
  name: string;
  overall_rating: 'severe' | 'high' | 'elevated' | 'low';
  basis: string;
  categories: BusinessImpactCategory[];
  tooling_count: number;
}

export interface ShellcodeCapabilities {
  payload_types: string[];
  targets: Record<string, string[]>;
  techniques: string[];
  note: string;
}
