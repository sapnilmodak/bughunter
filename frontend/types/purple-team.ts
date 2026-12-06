export type PurpleTeamExecutionKind =
  | 'manual'
  | 'recon'
  | 'exposed_service'
  | 'initial_access'
  | 'exploit_poc'
  | 'binary_exploit_dev';

export type PurpleTeamExecutionStatus = 'not_started' | 'running' | 'succeeded' | 'failed' | 'denied';

export interface PurpleTeamPhaseDef {
  phase_id: string;
  title: string;
  mitre_tactic_id: string;
  mitre_technique_id?: string | null;
  recommended_analysis_profile: string;
  description: string;
  execution_kind: PurpleTeamExecutionKind;
}

export interface PurpleTeamScenarioSummary {
  scenario_id: string;
  name: string;
  description: string;
  is_builtin: boolean;
  phase_count: number;
  created_at: number | null;
  updated_at: number | null;
}

export interface PurpleTeamScenarioDetail {
  scenario_id: string;
  name: string;
  description: string;
  is_builtin: boolean;
  phases: PurpleTeamPhaseDef[];
  created_at: number | null;
  updated_at: number | null;
}

export interface PurpleTeamPhaseState {
  phase_id: string;
  status: string;
  analysis_id: string | null;
  exploit_ids: string[];
  last_error?: string | null;
  notes?: string | null;
  execution_kind?: PurpleTeamExecutionKind;
  execution_status?: PurpleTeamExecutionStatus;
  execution_target?: string | null;
  execution_result_ref?: string | null;
}

export interface PurpleTeamPhaseExecutionLog {
  log_id: string;
  run_id: string;
  phase_id: string;
  execution_kind: string;
  target: string;
  executed_by: string;
  started_at: number;
  finished_at: number | null;
  success: boolean | null;
  summary: string | null;
  engine_output: Record<string, unknown> | null;
  error: string | null;
}

export interface PurpleTeamPhaseExecutionStatusResponse {
  execution_status: PurpleTeamExecutionStatus;
  execution_target: string | null;
  last_error: string | null;
  log: PurpleTeamPhaseExecutionLog | null;
}

export interface PurpleTeamRunDetail {
  run_id: string;
  scenario_id: string;
  scenario: PurpleTeamScenarioDetail | null;
  title: string;
  status: string;
  phases_state: PurpleTeamPhaseState[];
  created_by?: string | null;
  workspace_id?: string | null;
  created_at: number;
  updated_at: number;
}

export interface PurpleTeamRunSummary {
  run_id: string;
  scenario_id: string;
  title: string;
  status: string;
  phase_progress: { completed: number; total: number };
  created_at: number;
  updated_at: number;
}
