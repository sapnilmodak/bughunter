/**
 * Types for the multi-role authorization diff scanner (siorf/attack_engine/authz_diff_engine.py).
 */

export interface AuthzDiffRole {
  name: string;
  headers: Record<string, string>;
}

export interface AuthzDiffEndpointInput {
  url: string;
  method: string;
  safe_to_mutate: boolean;
  revert_body?: Record<string, unknown>;
  allow_irreversible_delete?: boolean;
}

export interface AuthzDiffMatrixRoleEntry {
  role: string;
  status_code: number | null;
  auth_loss: boolean;
  body_sample: string;
}

export interface AuthzDiffMatrixRow {
  endpoint: string;
  method: string;
  roles: AuthzDiffMatrixRoleEntry[];
  mutation_reverted?: boolean;
  generated_at: number;
}

export interface AuthzDiffFinding {
  vulnerability: string;
  endpoint: string;
  parameter: string;
  payload: string;
  confidence: number;
  severity: string;
  method: string;
  evidence: Record<string, any>;
}

export interface AuthzDiffStatistics {
  roles: number;
  endpoints_tested: number;
  matrix_rows: number;
  finding_count: number;
  methods_tested: string[];
}

export interface AuthzDiffRun {
  run_id: string;
  scan_id?: string | null;
  target: string;
  matrix: AuthzDiffMatrixRow[];
  evidence: Record<string, any>[];
  findings: AuthzDiffFinding[];
  statistics: AuthzDiffStatistics;
  created_at: number;
}

export interface AuthzDiffRunSummary {
  run_id: string;
  scan_id?: string | null;
  target: string;
  endpoints_tested: number;
  methods_tested: string[];
  finding_count: number;
  created_at: number;
}
