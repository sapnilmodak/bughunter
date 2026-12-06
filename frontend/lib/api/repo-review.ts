import { apiClient } from './client';

export type ReviewerMode =
  | 'strict_security'
  | 'buyer_due_diligence'
  | 'owasp_sast'
  | 'production_readiness';

export interface RepoReviewJob {
  review_id: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  results?: RepoReviewResults;
  created_at: number;
  updated_at: number;
}

export interface RepoReviewResults {
  repo: string;
  resolved_ref: string;
  reviewer_mode: ReviewerMode;
  final_verdict: string;
  buyer_ready_statement: string;
  repo_ingestion?: {
    files_seen: number;
    monorepo_candidates: string[];
    manifests_detected: string[];
    language_extensions: Record<string, number>;
  };
  dependency_risk?: {
    findings: Array<{
      file: string;
      line: number;
      severity: string;
      rule_id: string;
      description: string;
    }>;
    counts_by_severity: Record<string, number>;
  };
  counts_by_severity: Record<string, number>;
  module_summaries: Record<string, {
    summary?: string;
    counts_by_severity?: Record<string, number>;
    risk_score?: number;
    risk_band?: string;
  }>;
  pr_comments: Array<{
    module: string;
    file: string;
    line: number;
    severity: string;
    confidence: string;
    confidence_reason?: string;
    issue: string;
    snippet: string;
    impact: string;
    fix_suggestion: string;
    evidence_id?: string;
    evidence_source?: string;
    suppression?: string;
  }>;
  workflow_graph: {
    observed_edges: Array<{ from: string; to: string; evidence: string }>;
    broken_edges: Array<{ file: string; line?: number; issue: string; evidence: string; verdict?: string }>;
    routes?: Array<{ file: string; line: number; endpoint: string; kind: string; snippet: string }>;
  };
  build_test_evidence: {
    manifests: string[];
    test_files_detected: string[];
    commands?: Record<string, string[]>;
    warnings: string[];
  };
  evidence_bundle?: {
    schema_version: string;
    top_evidence: Array<Record<string, unknown>>;
    workflow_gaps: Array<Record<string, unknown>>;
    build_test_warnings: string[];
  };
  false_positive_policy: Record<string, boolean>;
  remediation_board?: {
    columns: Record<string, Array<Record<string, unknown>>>;
    counts: Record<string, number>;
  };
  ai_review?: {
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
  };
}

export interface RepoRefInput {
  repo_url: string;
  ref?: string;
  reviewer_mode: ReviewerMode;
  include_full_git_history?: boolean;
  monorepo_path?: string;
  private_token?: string;
}

export type RepoReviewComment = RepoReviewResults['pr_comments'][number];

/** Result of POST /repo-review/compare-git once the job completes (`results` of the job). */
export interface RepoCompareResults {
  review_type: 'repo_compare';
  base: { repo?: string; ref?: string; final_verdict?: string };
  head: { repo?: string; ref?: string; final_verdict?: string };
  final_verdict: string;
  buyer_ready_statement: string;
  new_findings: RepoReviewComment[];
  fixed_findings: RepoReviewComment[];
  carried_findings: RepoReviewComment[];
  pr_comments: RepoReviewComment[];
  remediation_progress: { new: number; fixed: number; carried: number };
}

export interface RepoCompareJob extends Omit<RepoReviewJob, 'results'> {
  results?: RepoCompareResults;
}

export const repoReviewApi = {
  /** Review two refs (base and head) and diff the findings. Poll `get(review_id)`; results are RepoCompareResults. */
  async compareGit(payload: { base: RepoRefInput; head: RepoRefInput }): Promise<{ review_id: string; status: string; message: string }> {
    return apiClient.post('/repo-review/compare-git', payload);
  },

  async getCompare(reviewId: string): Promise<RepoCompareJob> {
    return apiClient.get<RepoCompareJob>(`/repo-review/${reviewId}`);
  },

  async analyzeGit(payload: {
    repo_url: string;
    ref?: string;
    reviewer_mode: ReviewerMode;
    include_full_git_history?: boolean;
    monorepo_path?: string;
    private_token?: string;
  }): Promise<{ review_id: string; status: string; message: string }> {
    return apiClient.post('/repo-review/analyze-git', payload);
  },

  async get(reviewId: string): Promise<RepoReviewJob> {
    return apiClient.get<RepoReviewJob>(`/repo-review/${reviewId}`);
  },

  async ciGate(reviewId: string, payload?: { fail_on?: string; max_allowed?: number }): Promise<{
    passed: boolean;
    verdict: string;
    summary: string;
    blocking_count: number;
  }> {
    return apiClient.post(`/repo-review/${reviewId}/ci-gate`, payload || {});
  },

  async exportPdf(reviewId: string, lang: 'en' | 'ja' = 'en'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/repo-review/${reviewId}/export.pdf`, { responseType: 'blob', params: { lang } });
    return response.data;
  },

  async exportXlsx(reviewId: string, lang: 'en' | 'ja' = 'en'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/repo-review/${reviewId}/export.xlsx`, { responseType: 'blob', params: { lang } });
    return response.data;
  },

  async exportSarif(reviewId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/repo-review/${reviewId}/export.sarif`, { responseType: 'blob' });
    return response.data;
  },
};
