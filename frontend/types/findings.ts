/**
 * Finding-related types
 */

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus =
  | 'open'
  | 'in-progress'
  | 'triaged'
  | 'accepted-risk'
  | 'false-positive'
  | 'fixed'
  | 'retest-needed'
  | 'verified'
  | 'revoke_recommended'
  | 'false_positive'
  | 'accepted_risk'
  | 'retest_needed'
  | 'in_progress';

export interface FindingLifecycle {
  fingerprint?: string;
  status?: FindingStatus;
  owner?: string | null;
  due_date?: number | null;
  sla_policy?: string | null;
  risk_acceptance_reason?: string | null;
  false_positive_reason?: string | null;
  resolution_summary?: string | null;
  tags?: string[];
  revocation_checklist?: string[];
  retest_requested_at?: number | null;
  last_changed_at?: number | null;
  last_changed_by?: string | null;
}

export type ProofEvidenceType =
  | 'request_response'
  | 'screenshot'
  | 'replay'
  | 'code_location'
  | 'package_cve'
  | 'binary_trace';

export type ProofValidationLevel = 'passive' | 'active-safe' | 'exploit-confirmed';
export type ProofStatus = 'validated' | 'needs_analyst_review' | 'informational';

export interface WAFSignal {
  waf_detected: boolean;
  waf_vendor?: string | null;
  rate_limited: boolean;
  blocked_probe_count: number;
}

export interface AutomatedValidationSignal {
  status: 'VERIFIED' | 'LIKELY' | 'NOT_VERIFIED';
  reasons: string[];
}

export interface ScannerEvidenceAssessment {
  profile: string;
  title: string;
  source: string;
  status: 'evidence_captured' | 'signal_only' | 'imported_signal';
  summary: string;
  next_step: string;
  facts: Record<string, string | number>;
  finding_ref: string;
}

export interface TransportEvidenceAssessment {
  profile: string;
  title: string;
  status: 'signal_only' | 'https_redirect_observed' | 'evidence_confirmed' | 'inconclusive';
  source: string;
  summary: string;
  next_step: string;
  facts: Record<string, string | number>;
}

export interface FindingProof {
  finding_id: string;
  evidence_type: ProofEvidenceType;
  confidence: 'high' | 'medium' | 'low';
  validation_level: ProofValidationLevel;
  status: ProofStatus;
  replay_steps: Array<Record<string, any>>;
  redacted_request: Record<string, any>;
  redacted_response: Record<string, any>;
  why_this_is_real: string;
  why_this_is_not_noise: string;
  false_positive_reason?: string | null;
  retest_history?: Array<Record<string, any>>;
  waf_signal?: WAFSignal | null;
  automated_validation?: AutomatedValidationSignal | null;
  assessment?: TransportEvidenceAssessment;
  generated_at?: number;
}

/** Result of matching a finding's detected product+version against CVE
 * affected-version ranges (siorf/intel/version_matcher.py). Informational -
 * feeds exploitdb_guided_tester's candidate scoring, surfaced for analyst
 * context on why an ExploitDB candidate was boosted. */
export interface VersionMatch {
  matched: boolean;
  match_type: 'exact_version_in_range' | 'product_only' | 'none';
  cve_id: string;
  matched_range?: Record<string, any>;
  confidence_boost: number;
}

export interface FindingReplayBundle {
  bundle_id: string;
  scan_id: string;
  finding_index: number;
  finding_id: string;
  validation_level: ProofValidationLevel;
  steps: Array<Record<string, any>>;
  evidence: Record<string, any>;
  redaction_applied: boolean;
  generated_at: number;
}

/**
 * How a finding's exploit_validation was confirmed - set by
 * siorf/exploitation/exploit_verifier.py. "behavioral" means a real
 * confirmation (DOM-execution proof for XSS, a differential re-test for
 * SQLi) rather than a body/keyword-match guess.
 */
export type ConfidenceTier = 'behavioral' | 'keyword_match';

export interface DomVerificationEvidence {
  attempted?: boolean;
  dom_confirmed?: boolean;
  trigger?: string | null;
  dialog_message?: string | null;
  error?: string | null;
}

/** Extra evidence fields exploit_validation.evidence carries for a
 * behavioral confirmation (see ExploitVerifier._verify_xss_dom /
 * _verify_sqli_differential) - on top of whatever else evidence carries. */
export interface ExploitValidationEvidence {
  confidence_tier?: ConfidenceTier;
  dom_verification?: DomVerificationEvidence;
  dom_verification_skipped?: string;
  differential_gap?: number;
  true_status?: number;
  false_status?: number;
  true_length?: number;
  false_length?: number;
  baseline_status?: number | null;
  baseline_time?: number | null;
  response_status?: number | null;
  response_time?: number | null;
  skipped?: string;
  reason?: string;
  [key: string]: any;
}

/** Evidence shape for an api_idor_id_sweep finding
 * (siorf/attack_engine/api_attack_matrix.py::_run_id_sweep). */
export interface IdorSweepEvidence {
  swept_from?: string;
  swept_to?: string;
  mutation?: string;
  baseline_status?: number;
  diff_score?: number;
  bounded_offsets_tried?: number[];
  confidence_tier?: ConfidenceTier;
  [key: string]: any;
}

export interface Finding {
  scan_id: string;
  finding_index: number;
  vulnerability: string;
  severity: FindingSeverity;
  status: FindingStatus;
  fingerprint?: string;
  lifecycle?: FindingLifecycle;
  due_date?: number | null;
  sla_policy?: string | null;
  owner?: string | null;
  endpoint?: string;
  description: string;
  evidence?: string | Record<string, any> | IdorSweepEvidence;
  proof?: FindingProof;
  created_at: string;
  updated_at: string;
  verified?: boolean;
  assigned_to?: string;
  remediation?: Remediation;
  related_findings?: string[];
  exploitdb_matches?: ExploitDbFindingMatch[];
  exploit_intelligence?: Record<string, any>;
  exploit_playbook?: ExploitPlaybook;
  cve_ids?: string[];
  cvss?: Record<string, any>;
  poc?: FindingPoc;
  poc_verified?: boolean;
  verification_error?: string;
  exploit_validation?: {
    tested?: boolean;
    confirmed?: boolean;
    method?: string;
    reason?: string;
    error?: string;
    evidence?: ExploitValidationEvidence;
  };
  deep_exploitation?: {
    attempted?: boolean;
    success?: boolean;
    technique?: string;
    reason?: string;
    error?: string;
    evidence?: Record<string, any>;
  };
  triage?: {
    triage_score?: number;
    source?: string;
    llm_verdict?: 'confirmed' | 'false_positive' | 'uncertain';
    llm_reason?: string;
  };
}

export interface FindingDetail extends Omit<Finding, 'related_findings' | 'remediation'> {
  request?: {
    method?: string;
    url?: string;
    parameter?: string;
    payload?: string;
  };
  response?: {
    status_code?: number;
    body?: string;
  };
  poc?: FindingPoc;
  remediation: Remediation;
  comments?: Comment[];
  verification?: Verification;
  related_findings: Finding[];
  test_results?: Record<string, any>;
}

export interface FindingPoc {
  title?: string;
  description?: string;
  formats?: Record<string, string>;
  steps?: string[];
  evidence?: Record<string, any>;
  verification?: boolean;
}

export interface ExploitDbFindingMatch {
  edb_id: string;
  title: string;
  type?: string;
  platform?: string;
  cve_ids: string[];
  verified: boolean;
}

export interface ExploitPlaybook {
  playbook_id?: string;
  mode?: string;
  auto_execute_public_exploit?: boolean;
  requires_authorized_target?: boolean;
  cve_ids?: string[];
  nvd?: Array<Record<string, any>>;
  selected_exploitdb_candidate?: Record<string, any> | null;
  binary_analysis_context?: Record<string, any>;
  payload_classes?: string[];
  safe_payloads?: Array<{ class: string; payload: string; destructive?: string }>;
  exploit_blueprint?: Array<{ stage?: string; action?: string }>;
  test_plan?: Array<Record<string, any>>;
  gates?: string[];
}

export interface Remediation {
  steps: string[];
  priority: string;
  description?: string;
}

export interface Comment {
  id: string;
  user_id: string;
  username: string;
  content: string;
  created_at: string;
}

export interface Verification {
  verified: boolean;
  verified_by?: string;
  verified_at?: string;
  notes?: string;
}

export interface FindingFilters {
  severity?: FindingSeverity[];
  status?: FindingStatus[];
  owner?: string;
  sla_policy?: string;
  fingerprint?: string;
  due_before?: number;
  due_after?: number;
  overdue_only?: boolean;
  vulnerability?: string;
  endpoint?: string;
  scan_id?: string;
  date_from?: string;
  date_to?: string;
}

