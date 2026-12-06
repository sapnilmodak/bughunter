import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';
import { tenantConfig, tenantUrl } from './tenant';

export type ScanSource = 'sast' | 'sca' | 'secrets' | 'container' | 'scanner_module';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type SSDLCControl = {
  id: string;
  status: 'missing' | 'passed' | 'failed' | 'pending' | 'waived';
  required: boolean;
  /** True when only platform evidence (scan, validator, approval) can pass this control. */
  system_only?: boolean;
  /** "manual" | "scan:<source>" | "ai:inventory" | "ai:codebase" | "derived:findings" | "derived:approval" */
  satisfied_by?: string;
};
export type SSDLCPhase = { id: string; name: string; status: string; controls: SSDLCControl[] };

export type SSDLCEvidence = {
  evidence_id?: string;
  phase_id?: string;
  control_id: string;
  status: string;
  evidence_type?: string;
  reference?: string;
  notes?: string;
  created_by?: string;
  created_at?: number;
};

export type WorkflowStatus = 'open' | 'in_progress' | 'fixed' | 'closed';
export type SlaState = 'overdue' | 'due_soon' | 'on_track' | 'closed';

export type SSDLCFinding = {
  finding_id: string;
  title: string;
  severity: Severity;
  status: 'open' | 'closed' | string;
  retest_status?: string;
  remediation?: string;
  mappings?: { source?: string; scan_id?: string; cwe?: string; owasp?: string; mitre?: string };
  created_at?: number;
  updated_at?: number;
  /** Workflow: owner, due date (defaults to a severity-based SLA) and derived SLA state. */
  owner?: string | null;
  due_at?: number;
  due_is_default?: boolean;
  workflow_status?: WorkflowStatus;
  sla_state?: SlaState;
  days_remaining?: number | null;
};

export type ComplianceStatus = 'satisfied' | 'partial' | 'gap';
export type ComplianceRequirement = { ref: string; title: string; status: ComplianceStatus; controls: string[]; missing_controls: string[] };
export type ComplianceFramework = {
  id: string;
  name: string;
  total: number;
  satisfied: number;
  partial: number;
  gap: number;
  coverage_percent: number;
  requirements: ComplianceRequirement[];
};
export type SSDLCCompliance = { workspace_id: string; disclaimer: string; frameworks: ComplianceFramework[] };

export type TrendPoint = { t: number; coverage_percent: number; open_findings: number; blocking_findings: number };

export type BriefFinding = { title: string; severity: Severity; source?: string | null };
export type SSDLCCompare = {
  base: { id: string; name: string; release_name?: string; coverage_percent: number; open_findings: number };
  head: { id: string; name: string; release_name?: string; coverage_percent: number; open_findings: number };
  coverage_delta: number;
  findings: {
    new: BriefFinding[];
    resolved: BriefFinding[];
    persisting: BriefFinding[];
    unidentified?: Array<BriefFinding & { workspace: 'base' | 'head' }>;
    counts: { new: number; resolved: number; persisting: number };
  };
  controls_changed: Array<{ control: string; from: string; to: string }>;
};

export type SSDLCSummary = {
  posture: 'critical' | 'elevated' | 'stable' | 'in_progress';
  headline: string;
  highlights: string[];
  next_actions: Array<{ priority: 'high' | 'medium' | 'low'; text: string }>;
  text: string;
  generated_by: string;
};

export type SSDLCWorkspace = {
  id: string;
  name: string;
  intake_id?: string;
  release_name?: string;
  status: string;
  framework_inventory: Array<Record<string, unknown>>;
  phases: SSDLCPhase[];
  risk_summary: { open_findings: number; release_blocked: boolean; coverage_percent: number };
  created_at?: number;
  updated_at?: number;
  evidence?: SSDLCEvidence[];
  findings?: SSDLCFinding[];
};

export type SSDLCApproval = {
  approval_id: string;
  decision: 'approved' | 'rejected' | 'exception';
  approver: string;
  reason?: string;
  expires_at?: number | null;
  created_at: number;
};

export type SSDLCReleaseGate = {
  decision: string;
  missing_controls: string[];
  blocking_findings: SSDLCFinding[];
  coverage_percent: number;
  approval?: SSDLCApproval | null;
  approval_reasons?: string[];
  exception_applied?: boolean;
  generated_at?: number;
};

export type SSDLCInventoryValidation = {
  passed: boolean;
  checks: Array<Record<string, string | boolean>>;
  workspace: SSDLCWorkspace;
};

export type SSDLCPipelineRun = { run_id: string; module_id: string; status: string };
export type SSDLCPipeline = {
  workspace_id: string;
  target: string;
  runs: SSDLCPipelineRun[];
  rate_limits: Record<string, unknown>;
  approval_ticket?: string | null;
};

export const ssdlcApi = {
  list: () => apiClient.get<SSDLCWorkspace[]>('/ssdlc', tenantConfig()).then((res) => asArray<SSDLCWorkspace>(res)),
  create: (data: { name: string; intake_id?: string; release_name?: string; framework_inventory?: Array<Record<string, unknown>> }) => apiClient.post<SSDLCWorkspace>('/ssdlc', data, tenantConfig()),
  get: (id: string) => apiClient.get<SSDLCWorkspace>(`/ssdlc/${id}`, tenantConfig()),
  evidence: (id: string, data: { phase_id: string; control_id: string; status?: string; evidence_type: string; reference?: string; notes?: string }) => apiClient.post<SSDLCWorkspace>(`/ssdlc/${id}/evidence`, data, tenantConfig()),
  finding: (id: string, data: { title: string; severity?: string; mappings?: Record<string, unknown>; remediation?: string; owner?: string; due_at?: number }) => apiClient.post<SSDLCWorkspace>(`/ssdlc/${id}/findings`, data, tenantConfig()),
  /** Owner / due date / workflow status. Findings never close here; only a verified retest closes them. */
  updateFinding: (id: string, findingId: string, data: { owner?: string; due_at?: number; workflow_status?: Exclude<WorkflowStatus, 'closed'> }) =>
    apiClient.patch<SSDLCWorkspace>(`/ssdlc/${id}/findings/${findingId}`, data, tenantConfig()),
  compliance: (id: string) => apiClient.get<SSDLCCompliance>(`/ssdlc/${id}/compliance`, tenantConfig()),
  complianceCsv: (id: string) => apiClient.get(`/ssdlc/${id}/compliance`, tenantConfig({ params: { format: 'csv' }, responseType: 'blob' })),
  trend: (id: string) => apiClient.get<{ points: TrendPoint[] }>(`/ssdlc/${id}/trend`, tenantConfig()),
  summary: (id: string) => apiClient.get<SSDLCSummary>(`/ssdlc/${id}/summary`, tenantConfig()),
  compare: (base: string, head: string) => apiClient.get<SSDLCCompare>('/ssdlc/compare', tenantConfig({ params: { base, head } })),
  /** `passed` needs a newer, completed re-scan of the same source and target; `failed` re-opens the finding. */
  retest: (id: string, findingId: string, status: 'passed' | 'failed', rescan?: { source: ScanSource; scan_id: string }) =>
    apiClient.post<SSDLCWorkspace>(`/ssdlc/${id}/findings/${findingId}/retest/${status}`, rescan ?? {}, tenantConfig()),
  attachScan: (id: string, data: { source: ScanSource; scan_id: string }) => apiClient.post<SSDLCWorkspace>(`/ssdlc/${id}/scans`, data, tenantConfig()),
  releaseGate: (id: string) => apiClient.get<SSDLCReleaseGate>(`/ssdlc/${id}/release-gate`, tenantConfig()),
  validateAiInventory: (id: string, inventory: Array<Record<string, unknown>>) => apiClient.post<SSDLCInventoryValidation>(`/ssdlc/${id}/ai-ml/validate`, { inventory }, tenantConfig()),
  /** Queues live-safe scanner module runs against a target from the linked intake's allow-list. */
  pipeline: (id: string, data: { target: string; modules: string[]; config?: Record<string, unknown> }) => apiClient.post<SSDLCPipeline>(`/ssdlc/${id}/pipeline`, data, tenantConfig()),
  report: (id: string, format: 'json' | 'csv' | 'pdf' = 'json') => apiClient.get(`/ssdlc/${id}/report`, tenantConfig({ params: { format }, responseType: format === 'json' ? 'json' : 'blob' })),
  detectAiFromSca: (id: string, scanId: string) => apiClient.post(`/ssdlc/${id}/ai-ml/detect-from-sca`, { scan_id: scanId }, tenantConfig()),
  approval: (id: string, data: { decision: 'approved' | 'rejected' | 'exception'; reason: string; expires_at?: number }) => apiClient.post(`/ssdlc/${id}/approvals`, data, tenantConfig()),
  analyzeAiCodebase: (id: string, file: File) => apiClient.upload(tenantUrl(`/ssdlc/${id}/ai-ml/analyze-codebase`), file),
  notify: (id: string, data: { channel: 'email' | 'slack' | 'webhook'; destination: string; event?: string; payload?: Record<string, unknown> }) =>
    apiClient.post<{ notification_id: string; status: string }>(`/ssdlc/${id}/notifications`, data, tenantConfig()),
};
