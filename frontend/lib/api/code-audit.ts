import { apiClient } from './client';
import { tenantConfig, tenantUrl } from './tenant';
import { asArray } from '@/lib/utils/asArray';

export interface GitBlameAttribution {
  commit_sha: string;
  author: string;
  date: string;
  message: string;
}

export interface CodeAuditFinding {
  category: string;
  rule_id: string;
  file: string;
  line: number;
  severity: 'info' | 'low' | 'medium' | 'high';
  description: string;
  snippet: string;
  evidence: Record<string, unknown> & {
    git_blame?: GitBlameAttribution;
    // Checks the detector itself performed (e.g. "no import edge from any entrypoint").
    checked?: string[];
    // Independent verifier result; "confirmed" findings always carry verdict "verified".
    verification?: {
      verdict: 'verified' | 'unverified' | 'rejected';
      checks: Array<{ name: string; passed: boolean; detail: string }>;
    };
  };
  // "pattern" (regex/string match) or "ast" (real syntax-tree analysis,
  // Python files only) - see siorf/code_audit/ast_detectors.py.
  detection_method: 'pattern' | 'ast' | 'evidence';
  // Strength of the detector's own evidence; drives confidence_tier
  // (proof -> confirmed, strong -> needs_review, weak -> suppressed).
  evidence_strength?: 'proof' | 'strong' | 'weak';
  confidence_score: number;
  confidence_tier: 'confirmed' | 'needs_review' | 'suppressed';
  review_bucket: 'confirmed' | 'needs_review' | 'suppressed';
  noise_reasons: string[];
  validation_tags: string[];
}

export type TrustBand = 'clean' | 'minor concerns' | 'notable concerns' | 'significant concerns';

export interface FileTrustScore {
  trust_score: number;
  trust_band: TrustBand;
  top_categories: string[];
}

export interface AIReview {
  available: boolean;
  provider: string;
  model: string | null;
  professional_summary: string;
  workflow_assessment: string;
  top_actions: string[];
  evidence_notes: string[];
  noise_notes: string[];
  review_findings?: Array<{
    evidence_id: string;
    file: string;
    line: number;
    snippet: string;
    issue: string;
    impact: string;
    fix: string;
    confidence: string;
    category: string;
  }>;
  workflow_gaps?: Array<Record<string, unknown>>;
  false_positive_suppression?: string[];
  final_verdict?: string;
  message: string;
}

export interface CodeAuditFileStat {
  path: string;
  extension: string;
  size_bytes: number;
  finding_count: number;
  trust_score: number | null;
  trust_band: TrustBand | null;
}

export type HonestyBand = 'clean' | 'minor concerns' | 'notable concerns' | 'significant concerns';

export interface CodeAuditResults {
  filename: string;
  source_type?: 'zip_source' | 'xlsx_workbook' | string;
  files_scanned: number;
  files_skipped: number;
  truncated: boolean;
  language_breakdown: Record<string, number>;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  review_buckets: Record<string, number>;
  summary: string;
  findings: CodeAuditFinding[];
  file_stats: CodeAuditFileStat[];
  honesty_score: number;
  honesty_band: HonestyBand;
  // True only when the uploaded zip contained a parseable .git directory -
  // False is a normal outcome for a snapshot-only upload, not an error.
  git_history_available: boolean;
  file_trust_scores: Record<string, FileTrustScore>;
  reviewer_mode?: string;
  final_verdict?: string;
  buyer_ready_statement?: string;
  pr_comments?: Array<{
    evidence_id?: string;
    module: string;
    file: string;
    line: number;
    severity: string;
    // 'confirmed' | 'needs_review'; suppressed items are never emitted.
    confidence: string;
    confidence_reason?: string;
    cwe?: string;
    engine?: string;
    dataflow_steps?: Array<{ file?: string; line: number; message?: string; content?: string; role?: string }>;
    corroborated_by?: string[];
    issue: string;
    snippet: string;
    impact: string;
    fix_suggestion: string;
    evidence_source?: string;
    suppression?: string;
  }>;
  tier_counts?: { confirmed: Record<string, number>; needs_review: Record<string, number> };
  workflow_graph?: {
    observed_edges: Array<{ from: string; to: string; evidence: string }>;
    broken_edges: Array<{ file: string; line?: number; issue: string; evidence: string; verdict?: string; confidence?: string }>;
    routes?: Array<{ file: string; line: number; endpoint: string; kind: string; snippet: string }>;
  };
  build_test_evidence?: {
    manifests: string[];
    test_files_detected: string[];
    commands?: Record<string, string[]>;
    warnings: string[];
  };
  dependency_risk?: {
    findings: Array<Record<string, unknown>>;
    counts_by_severity: Record<string, number>;
  };
  repo_ingestion?: {
    files_seen: number;
    monorepo_candidates: string[];
    manifests_detected: string[];
    language_extensions: Record<string, number>;
  };
  false_positive_policy?: Record<string, unknown>;
  workbook_tables?: Array<{
    sheet: string;
    headers: string[];
    rows: Record<string, string>[];
    row_count: number;
  }>;
  evidence_cards?: CodeAuditFinding[];
  // What the static analysis could and could not see. Dead-code claims are only as strong as this:
  // file_level_dead_code_analysis is false when no entrypoint was found (reachability proves nothing).
  analysis_coverage?: {
    entrypoints_found: number;
    import_edges: number;
    dynamic_import_sites: number;
    file_level_dead_code_analysis: boolean;
    packaging_metadata_present: boolean;
  };
  // Counts of shown findings by verifier verdict ("verified" = confirmed with every check passed).
  verification_summary?: Record<string, number>;
  ai_review?: AIReview;
  // Set by the API for audits produced by the earlier score-based triage.
  legacy_triage?: boolean;
  sast?: {
    findings: Array<Record<string, unknown>>;
    tier_counts?: { confirmed: number; needs_review: number; suppressed: number };
    error?: string;
    engines?: Record<string, { enabled?: boolean; ran: boolean; reason?: string | null }>;
  };
}

export interface CodeAuditStatistics {
  source_type?: string;
  files_scanned?: number;
  finding_count?: number;
  confirmed_count?: number;
  needs_review_count?: number;
  suppressed_count?: number;
  confirmed_blocking_count?: number;
  final_verdict?: string;
  evidence_count?: number;
  workbook_sheet_count?: number;
  counts_by_category?: Record<string, number>;
  counts_by_severity?: Record<string, number>;
  review_buckets?: Record<string, number>;
  honesty_score?: number;
  honesty_band?: HonestyBand;
  ai_review_available?: boolean;
  ai_review_provider?: string;
}

export interface CodeAudit {
  audit_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  results: CodeAuditResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_at: number;
  updated_at: number;
}

export interface CodeAuditProgress {
  audit_id: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: CodeAuditStatistics;
  created_at: number;
  updated_at: number;
}

export interface CodeAuditListItem {
  audit_id: string;
  file_path: string;
  file_hash: string;
  status: 'running' | 'completed' | 'failed';
  statistics: CodeAuditStatistics;
  created_at: number;
  updated_at: number;
}

export type SuppressionScope = 'finding' | 'file' | 'rule';

export interface SuppressionRule {
  suppression_id: string;
  scope: SuppressionScope;
  rule_id: string;
  file: string | null;
  line: number | null;
  reason: string;
  created_by: string | null;
  created_at: number;
}

export interface SuppressionCreate {
  scope: SuppressionScope;
  rule_id: string;
  file?: string | null;
  line?: number | null;
  reason: string;
}

export const codeAuditApi = {
  /**
   * Upload a codebase zip and start a code-honesty audit.
   */
  async analyze(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ audit_id: string; status: string; message: string }> {
    // timeout 0 = no client-side limit: a multi-GB zip can take as long as it
    // needs to upload. The analysis itself runs in the background server-side
    // (we poll progress), so this only covers the upload transfer.
    return apiClient.upload(tenantUrl('/code-audit/analyze'), file, onProgress, 0);
  },

  async importWorkbook(
    file: File,
    onProgress?: (progress: number) => void
  ): Promise<{ audit_id: string; status: string; message: string }> {
    return apiClient.upload(tenantUrl('/code-audit/import-workbook'), file, onProgress, 0);
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
    reviewer_mode?: string;
    include_full_git_history?: boolean;
    monorepo_path?: string;
    private_token?: string;
  }): Promise<{ audit_id: string; status: string; source: string; resolved_ref: string; message: string }> {
    return apiClient.post('/code-audit/analyze-git', payload, tenantConfig());
  },

  /**
   * Get full audit results.
   */
  async get(auditId: string): Promise<CodeAudit> {
    return apiClient.get<CodeAudit>(`/code-audit/${auditId}`, tenantConfig());
  },

  /**
   * Lightweight polling endpoint - status/progress/statistics only.
   */
  async getProgress(auditId: string): Promise<CodeAuditProgress> {
    return apiClient.get<CodeAuditProgress>(`/code-audit/${auditId}/progress`, tenantConfig());
  },

  async delete(auditId: string): Promise<{ status: string; audit_id: string }> {
    return apiClient.delete(`/code-audit/${auditId}`, tenantConfig());
  },

  /**
   * List past audits (lightweight - no full findings payload).
   */
  async list(params?: {
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<CodeAuditListItem[]> {
    return apiClient.get<CodeAuditListItem[]>('/code-audit', tenantConfig({ params })).then((res) => asArray<CodeAuditListItem>(res));
  },

  /**
   * Download a PDF (or Markdown fallback) report for a completed audit.
   */
  async exportPdf(auditId: string, lang: 'en' | 'ja' = 'en'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/code-audit/${auditId}/export.pdf`, {
      responseType: 'blob',
      params: { ...tenantConfig().params, lang },
    });
    return response.data;
  },

  async exportXlsx(auditId: string, lang: 'en' | 'ja' = 'en'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/code-audit/${auditId}/export.xlsx`, {
      responseType: 'blob',
      params: { ...tenantConfig().params, lang },
    });
    return response.data;
  },

  async exportSarif(auditId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/code-audit/${auditId}/export.sarif`, {
      responseType: 'blob',
      params: tenantConfig().params,
    });
    return response.data;
  },

  /**
   * False-positive suppression rules. Scoped to 'finding' (exact rule_id+file+line),
   * 'file' (rule_id+file), or 'rule' (rule_id everywhere) — see the backend docstring
   * in siorf/code_audit/suppressions.py. Applied live to the findings of every audit
   * in the workspace, no re-scan needed.
   */
  async listSuppressions(): Promise<{ rules: SuppressionRule[]; count: number }> {
    return apiClient.get('/code-audit/suppressions', tenantConfig());
  },

  async createSuppression(data: SuppressionCreate): Promise<{ status: string; rule: SuppressionRule }> {
    return apiClient.post('/code-audit/suppressions', data, tenantConfig());
  },

  async deleteSuppression(suppressionId: string): Promise<{ status: string; suppression_id: string }> {
    return apiClient.delete(`/code-audit/suppressions/${suppressionId}`, tenantConfig());
  },
};
