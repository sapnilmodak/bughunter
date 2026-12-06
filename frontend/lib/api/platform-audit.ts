import { apiClient } from './client';
import { authApi } from './auth';
import { getSelectedRun } from '@/lib/platform-audit/selectedRun';

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  run_id?: string | null;
}

export interface AuditStage {
  name: string;
  status: string;
  progress: number;
  duration_ms: number | null;
  error: string | null;
  retry_count: number;
  item_count: number;
}

export type TargetType = 'self' | 'git' | 'upload' | 'path';

/** What a run audits. `self` is this platform's own repository. */
export interface RunTargetInput {
  type: 'self' | 'git' | 'path';
  url?: string;
  ref?: string;
  path?: string;
}

export interface AuditRun {
  run_id: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'partially_completed';
  created_at: number;
  started_at: number | null;
  completed_at: number | null;
  error: string | null;
  /** Display name of the audited project (repository / archive / folder name). */
  scope_root?: string;
  target_type?: TargetType;
  /** git: repository URL; upload: archive label. Never a server path. */
  target_ref?: string | null;
  target_branch?: string | null;
  stages?: AuditStage[];
}

/** Counts come from persisted audit data. `null` means "not measured", never zero. */
export interface AuditSummary {
  run_id: string | null;
  /** `platform` = this codebase (deep, layout-aware discovery); `generic` = any other project (layout-agnostic discovery). */
  profile?: 'platform' | 'generic' | null;
  languages?: Record<string, number>;
  target?: { type: TargetType; name: string | null; branch: string | null; url: string | null };
  repositories?: number;
  frontend_modules?: number;
  backend_services?: number;
  api_endpoints?: number;
  unauthenticated_api_endpoints?: number;
  database_tables?: number;
  migrations?: number;
  engines?: number;
  dependencies?: number;
  middleware?: number;
  background_workers?: number;
  agent_types?: number;
  background_task_call_sites?: number;
  error_handlers?: number;
  yaml_assessment_tests?: number;
  test_files?: number;
  tests_discovered?: number;
  tests_statically_skipped?: number;
  tests_passing?: number | null;
  tests_failing?: number | null;
  unverified_components?: number;
  broken_components?: number;
  critical_technical_debt?: number;
  stale_reviews?: number;
  pending_audit_tasks?: number;
  frontend_status_breakdown?: Record<string, number>;
  open_findings_by_severity?: Record<string, number>;
  open_technical_debt_by_severity?: Record<string, number>;
  evidence_records?: number;
  relationships?: number;
}

export interface AuditEvidence {
  evidence_id: string;
  stage: string;
  owner_kind: string;
  owner_key: string;
  type: string;
  path: string;
  line_start: number | null;
  line_end: number | null;
  sha256: string | null;
  verification_status: string;
  collected_at: number;
}

/** `detail` is a JSON document stored as text. */
export interface AuditEvent { event_id: string; run_id: string | null; actor: string | null; action: string; detail: string; created_at: number }

export interface AuditRelationship {
  rel_id: string;
  src_kind: string;
  src_key: string;
  dst_kind: string;
  dst_key: string;
  rel_type: string;
  basis: string;
  data?: Record<string, any>;
}

export interface AuditItem {
  item_id: string;
  kind: string;
  key: string;
  name: string;
  status: string | null;
  verification_status: string;
  data: Record<string, any>;
  evidence?: AuditEvidence[];
  relationships?: AuditRelationship[];
  findings?: AuditFindingRef[];
}

export interface AuditFindingRef {
  finding_id: string;
  kind: string;
  title: string;
  severity: string;
  verification_status: string;
  status: string;
}

export interface ApiRequestSchema {
  params: { name: string; in: string; type: string | null }[];
  body_model: string | null;
  body_fields: string[];
}

export interface AuditApi {
  api_id: string;
  run_id: string;
  method: string;
  path: string;
  handler: string;
  router_file: string;
  auth_required: number;
  permission: string | null;
  has_response_model: number;
  data: {
    request_schema?: ApiRequestSchema;
    response_model?: string | null;
    documented_error_codes?: number[];
    raised_error_codes?: number[];
    validation?: string;
    auth_mechanism?: string;
    frontend_consumers?: { client: string; line: number; url: string }[];
    test_references?: { count: number; files: string[]; note: string };
  };
  database_dependencies?: { table: string; basis: string; via?: string }[];
  frontend_modules?: string[];
  evidence?: AuditEvidence[];
}

export interface ApiCheckResult {
  eligible: boolean;
  reason?: string;
  api: string;
  unauthenticated_probe?: { status: number; latency_ms: number; rejected: boolean; content_type?: string | null };
  authenticated_probe?: { status: number; latency_ms: number; content_type?: string | null; size_bytes: number; json_top_level_keys?: string[] | string };
  declared_auth_required?: boolean;
  observations?: string[];
  contract_ok?: boolean;
  note?: string;
}

export interface AuditTable {
  table_id: string;
  run_id: string;
  name: string;
  defined_in: string;
  in_alembic: number;
  in_runtime_ddl: number;
  data: {
    columns: { name: string; type: string; nullable: boolean }[];
    primary_key: string[];
    foreign_keys: { column: string; ref_table: string; ref_column: string }[];
    indexes: { name: string; unique: boolean; columns: string[] }[];
    also_defined_in?: string[];
  };
  evidence?: AuditEvidence[];
  relationships?: AuditRelationship[];
}

export interface AuditFinding {
  finding_id: string;
  kind: 'finding' | 'technical_debt';
  title: string;
  severity: string;
  component: string | null;
  source_path: string | null;
  line: number | null;
  description: string;
  impact: string | null;
  remediation: string | null;
  verification_status: string;
  status: string;
  status_note?: string | null;
  evidence?: AuditEvidence[];
}

export interface GraphPayload {
  nodes: { id: string; type: string; label: string; status?: string | null; verification?: string | null; item_id?: string; table_id?: string }[];
  edges: { source: string; target: string; type: string; basis: string }[];
  run_id: string | null;
  scanned_at?: number | null;
}

export interface AssessmentFeature {
  name: string;
  status: string;
  relationship_class?: string;
  notes?: string;
  stale?: boolean;
  evidence?: { path: string; line_start?: number | null; line_end?: number | null; state?: string; note?: string }[];
}

export interface AssessmentData {
  title: string;
  summary: string;
  features: AssessmentFeature[];
  gaps?: { id: string; title: string; priority: string; recommendation: string }[];
  measurements?: { what: string; value: string; environment: string }[];
  reviewed_at?: string;
  reviewer?: string;
  verification_method?: string;
  stale?: boolean;
}

export interface AuditTargetCapabilities {
  types: Record<TargetType, boolean>;
  allowed_root_names: string[];
  git_hosts_allowlist: string[];
  limits: { max_upload_mb: number; max_unpacked_mb: number; max_clone_mb: number; clone_timeout_s: number };
}

export interface AuditConfig {
  scope_root_name: string;
  scope_root_source: string;
  client_supplied_paths_accepted: boolean;
  targets?: AuditTargetCapabilities;
  stages: string[];
  report_formats: string[];
  csv_inventories: string[];
  limits: Record<string, number>;
  skipped_directories: string[];
  skipped_root_only_directories: string[];
  skips_env_files: boolean;
  follows_symlinks: boolean;
  executes_repository_code: boolean;
  review_register_path: string;
  permissions: Record<string, string>;
  finding_statuses: string[];
  run_statuses: string[];
}

export interface ReportMeta {
  report_id: string;
  run_id: string;
  format: 'json' | 'csv' | 'pdf';
  sha256: string;
  created_by: string | null;
  created_at: number;
}

/** Results produced elsewhere and uploaded; the platform parses them and never runs tests. */
export interface TestTotals {
  tests: number;
  passed: number;
  failed: number;
  errors: number;
  skipped: number;
  /** null = the report carries no timings (unknown, not zero). */
  duration_seconds: number | null;
}

export interface TestReportFile { kind: 'junit' | 'coverage'; name: string; bytes: number; sha256: string; format: string }

export interface TestReportHead {
  report_id: string;
  run_id: string;
  uploaded_by: string | null;
  uploaded_at: number;
  commit_id: string | null;
  run_commit: string | null;
  files: TestReportFile[];
  totals: TestTotals;
  warnings: string[];
  /** null = no coverage report was uploaded. */
  coverage: { formats: string[]; lines: number; covered: number; percent: number | null; file_count: number; matches?: Record<string, number> } | null;
}

export interface TestFailure {
  status: 'failed' | 'error';
  name: string;
  classname: string;
  suite: string;
  file: string | null;
  type: string | null;
  message: string;
  message_truncated: boolean;
}

export interface TestChangeGroup { count: number; tests: { name: string; classname: string; file: string | null }[] }

export interface TestComparison {
  previous: { report_id: string; run_id: string; uploaded_at: number; commit_id: string | null; totals: TestTotals };
  newly_failing: TestChangeGroup;
  failing_not_in_previous: TestChangeGroup;
  fixed: TestChangeGroup;
  still_failing: TestChangeGroup;
  previously_failing_now_skipped: TestChangeGroup;
  previously_failing_not_in_report: TestChangeGroup;
  tests_added: number;
  tests_removed: number;
  coverage_percent: { previous: number | null; current: number | null };
}

export interface RouterCoverage {
  router_file: string;
  /** `no_data` = the uploaded report says nothing about this file. It does not mean the router is untested. */
  state: 'has_data' | 'no_data' | 'ambiguous';
  lines: number | null;
  covered: number | null;
  percent: number | null;
  report_path: string | null;
}

export interface TestReport extends TestReportHead {
  failures: TestFailure[];
  comparison: TestComparison | null;
  routers: RouterCoverage[] | null;
}

export interface CoverageFile {
  path: string;
  lines: number;
  covered: number;
  percent: number | null;
  inventory_path: string | null;
  match: 'unambiguous' | 'ambiguous' | 'not_in_inventory';
  candidates: string[];
}

export type InventoryKind =
  |'repository' | 'backend_service' | 'frontend_module' | 'engine' | 'dependency' | 'test_file' | 'deployment'
  | 'attack_graph' | 'purple_team' | 'migration' | 'assessment' | 'middleware' | 'worker' | 'agent'
  | 'background_task_site' | 'error_handler' | 'module_library';

type Q = Record<string, string | number | boolean | undefined>;
const B = '/platform-audit';

export const PLATFORM_AUDIT_PERMISSIONS = {
  read: 'platform_audit:read',
  run: 'platform_audit:run',
  manage: 'platform_audit:manage',
} as const;

/** Every read screen follows the run the user picked in the header; an explicit run_id always wins. */
const scoped = (params?: Q): Q => ({ ...(params ?? {}), run_id: params?.run_id ?? getSelectedRun() });

export const platformAuditApi = {
  /** Permissions come from the server (/auth/me). They only shape the UI; the backend enforces every call. */
  async permissions(): Promise<string[]> {
    const me = await authApi.getCurrentUser();
    return me.permissions ?? [];
  },
  summary: (run_id?: string) => apiClient.get<AuditSummary>(`${B}/summary`, { params: { run_id: run_id ?? getSelectedRun() } }),
  graph: (run_id?: string) => apiClient.get<GraphPayload>(`${B}/graph`, { params: { run_id: run_id ?? getSelectedRun() } }),
  config: () => apiClient.get<AuditConfig>(`${B}/config`),

  listRuns: (params?: Q) => apiClient.get<Page<AuditRun>>(`${B}/runs`, { params }),
  getRun: (id: string) => apiClient.get<AuditRun>(`${B}/runs/${id}`),
  /** Omit `target` to audit this platform. Anything else needs platform_audit:manage as well as :run (the server enforces it). */
  createRun: (target?: RunTargetInput) => apiClient.post<AuditRun>(`${B}/runs`, target ?? {}),
  /** Audit a ZIP of a project folder (works even though the API runs in Docker and cannot see your disk). */
  uploadRun: (file: File, onProgress?: (pct: number) => void) =>
    apiClient.post<AuditRun>(`${B}/runs/upload`, file, {
      params: { filename: file.name },
      headers: { 'Content-Type': 'application/zip' },
      timeout: 10 * 60 * 1000,
      onUploadProgress: (e: { loaded: number; total?: number }) => { if (onProgress && e.total) onProgress(Math.round((e.loaded * 100) / e.total)); },
    }),
  startRun: (id: string) => apiClient.post<AuditRun>(`${B}/runs/${id}/start`, {}),
  cancelRun: (id: string) => apiClient.post<AuditRun>(`${B}/runs/${id}/cancel`, {}),

  inventory: (kind: InventoryKind, params?: Q) => apiClient.get<Page<AuditItem>>(`${B}/inventory/${kind}`, { params: scoped(params) }),
  getItem: (id: string) => apiClient.get<AuditItem>(`${B}/items/${id}`),

  // Kind-restricted views of the same records: the server answers 404 when the id belongs to another kind.
  repositories: (params?: Q) => apiClient.get<Page<AuditItem>>(`${B}/repositories`, { params: scoped(params) }),
  repository: (id: string) => apiClient.get<AuditItem>(`${B}/repositories/${id}`),
  components: (params?: Q) => apiClient.get<Page<AuditItem>>(`${B}/components`, { params: scoped(params) }),
  component: (id: string) => apiClient.get<AuditItem>(`${B}/components/${id}`),
  engines: (params?: Q) => apiClient.get<Page<AuditItem>>(`${B}/engines`, { params: scoped(params) }),
  engine: (id: string) => apiClient.get<AuditItem>(`${B}/engines/${id}`),
  tests: (params?: Q) => apiClient.get<Page<AuditItem>>(`${B}/tests`, { params: scoped(params) }),
  test: (id: string) => apiClient.get<AuditItem>(`${B}/tests/${id}`),
  inventoryItem: (kind: InventoryKind, id: string) => apiClient.get<AuditItem>(`${B}/inventory/${kind}/${id}`),
  /** The activity log of every audit, ignoring the run picked in the header. */
  allEvents: (limit: number, offset: number) => apiClient.get<Page<AuditEvent>>(`${B}/events`, { params: { limit, offset } }),

  apis: (params?: Q) => apiClient.get<Page<AuditApi>>(`${B}/apis`, { params: scoped(params) }),
  getApi: (id: string) => apiClient.get<AuditApi>(`${B}/apis/${id}`),
  checkApi: (id: string) => apiClient.post<ApiCheckResult>(`${B}/apis/${id}/check`, {}),

  tables: (params?: Q) => apiClient.get<Page<AuditTable>>(`${B}/database/tables`, { params: scoped(params) }),
  getTable: (id: string) => apiClient.get<AuditTable>(`${B}/database/tables/${id}`),
  relationships: (params?: Q) => apiClient.get<Page<AuditRelationship>>(`${B}/database/relationships`, { params: scoped(params) }),
  schemas: (run_id?: string) => apiClient.get<{ run_id: string | null; items: AuditItem[] }>(`${B}/database/schemas`, { params: { run_id: run_id ?? getSelectedRun() } }),
  comparison: (run_id?: string) =>
    apiClient.get<{ run_id: string | null; both: string[]; alembic_only: string[]; runtime_ddl_only: { name: string; defined_in: string }[]; limitation: string }>(
      `${B}/database/comparison`, { params: { run_id: run_id ?? getSelectedRun() } }),

  findings: (params?: Q) => apiClient.get<Page<AuditFinding>>(`${B}/findings`, { params: scoped(params) }),
  getFinding: (id: string) => apiClient.get<AuditFinding>(`${B}/findings/${id}`),
  updateFinding: (id: string, status: string, note?: string) => apiClient.patch<AuditFinding>(`${B}/findings/${id}`, { status, note }),

  testReports: (runId: string, params?: Q) => apiClient.get<Page<TestReportHead>>(`${B}/runs/${runId}/test-reports`, { params }),
  /** Needs platform_audit:run. The files are parsed by the server; nothing is executed. */
  uploadTestReport: (runId: string, input: { junit: File[]; coverage: File[]; commitId?: string }) => {
    const form = new FormData();
    input.junit.forEach((f) => form.append('junit', f));
    input.coverage.forEach((f) => form.append('coverage', f));
    if (input.commitId) form.append('commit_id', input.commitId);
    return apiClient.post<TestReport>(`${B}/runs/${runId}/test-reports`, form, { headers: { 'Content-Type': 'multipart/form-data' }, timeout: 5 * 60 * 1000 });
  },
  testReport: (id: string) => apiClient.get<TestReport>(`${B}/test-reports/${id}`),
  testReportCoverage: (id: string, params?: Q) => apiClient.get<Page<CoverageFile> & { has_coverage: boolean }>(`${B}/test-reports/${id}/coverage`, { params }),

  evidence: (params?: Q) => apiClient.get<Page<AuditEvidence>>(`${B}/evidence`, { params: scoped(params) }),
  events: (params?: Q) => apiClient.get<Page<AuditEvent>>(`${B}/events`, { params: scoped(params) }),

  reports: (params?: Q) => apiClient.get<Page<ReportMeta>>(`${B}/reports`, { params }),
  generateReport: (runId: string, format: 'json' | 'csv' | 'pdf', inventory?: string) =>
    apiClient.post<ReportMeta>(`${B}/reports/${runId}/generate`, {}, { params: { format, inventory } }),
  downloadReport: (id: string) => apiClient.get<Blob>(`${B}/reports/${id}`, { params: { download: true }, responseType: 'blob' }),
};
