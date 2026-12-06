/**
 * Binary analysis types
 */

import type { PaginatedResponse } from './api';

export interface BinaryAnalysis {
  analysis_id: string;
  file_id?: string;
  filename: string;
  file_size: number;
  file_hash: string;
  analysis_type: 'static' | 'dynamic' | 'comprehensive';
  status: 'pending' | 'running' | 'completed' | 'failed' | 'paused';
  progress: number;
  created_at: string;
  updated_at: string;
  completed_at?: string;
  /** Detected container/binary format from analysis results (e.g. apk, pe, macho). */
  format?: string;
  /** Analysis profile used (quick, deep, malware, mobile, …). */
  profile?: AnalysisProfileName | string;
  /** Android package name when format is apk. */
  package_name?: string;
  analysis_applicability?: AnalysisApplicability;
  analysis_summary_message?: string;
  /** Per-stage executed/degraded/unavailable/skipped breakdown - "status: completed"
   * only means the pipeline finished without raising, not that every stage ran. */
  analysis_coverage?: {
    stages: Array<{ stage: string; status: string; detail?: string | null }>;
    fully_executed: boolean;
    unavailable_stages: string[];
  };
  results?: AnalysisResults & {
    profile?: AnalysisProfileName;
    recursive_artifacts?: RecursiveArtifact[];
    correlation?: CorrelationSummary;
    binary_info?: BinaryInfo;
    /** Declared format, ISA routing, and whether native / dynamic analysis ran. */
    analysis_flow?: AnalysisFlow;
  };
}

export type AnalysisProfileName =
  | 'quick'
  | 'deep'
  | 'malware'
  | 'mobile'
  | 'firmware'
  | 'exploitability';

export interface BinaryToolkitManifest {
  version: string;
  profiles: AnalysisProfileName[];
  artifact_support: {
    native: string[];
    mobile: string[];
    documents_and_archives: string[];
    firmware_and_images: string[];
  };
  analysis_surfaces: string[];
  tooling: {
    built_in: string[];
    optional_remote_packages: string[];
    manual_desktop_extras: string[];
  };
  fuzzing: {
    strategies: string[];
    focus: string[];
    note: string;
  };
  linker_and_interpreter_visibility: string[];
}

export interface PseudoDecompileResponse {
  analysis_id: string;
  language: 'pseudo_c' | string;
  function: string;
  start_address: string;
  line_count: number;
  confidence: string;
  locals?: Array<Record<string, unknown>>;
  parameters?: Array<Record<string, unknown>>;
  calls?: string[];
  branch_count?: number;
  cfg_summary?: Record<string, unknown>;
  warnings: string[];
  pseudocode: string;
  note: string;
}

export interface DexSummaryResponse {
  analysis_id: string;
  dex_count: number;
  dex_files: Array<Record<string, unknown>>;
  note: string;
}

export interface AndroidResourceSummaryResponse {
  analysis_id: string;
  is_apk_like: boolean;
  file_count?: number;
  manifest_present?: boolean;
  resources_arsc_present?: boolean;
  resource_counts: Record<string, number>;
  dex_files: Array<Record<string, unknown>>;
  native_libraries: Array<Record<string, unknown>>;
  assets: Array<Record<string, unknown>>;
  certificates: Array<Record<string, unknown>>;
  files: Array<Record<string, unknown>>;
  note?: string;
}

export interface InternalRuleRequest {
  rules: Array<{
    name: string;
    strings: Array<string | { id?: string; name?: string; value: string; type?: 'string' | 'hex' | 'regex'; nocase?: boolean; wide?: boolean }>;
    condition?: 'any' | 'all' | 'none' | string;
    tag?: string;
    severity?: string;
  }>;
}

export interface InternalRuleScanResponse {
  analysis_id: string;
  matched: boolean;
  match_count: number;
  matches: Array<Record<string, unknown>>;
}

export interface SymbolRecoveryResponse {
  analysis_id: string;
  symbol_count: number;
  symbols: Array<Record<string, unknown>>;
}

export interface TypeHintsResponse {
  analysis_id: string;
  api_prototypes: Array<Record<string, unknown>>;
  register_types: Array<Record<string, unknown>>;
  local_types?: Array<Record<string, unknown>>;
  parameter_types?: Array<Record<string, unknown>>;
  note: string;
}

export interface PatchPreviewRequest {
  patches: Array<{ offset: number | string; hex: string }>;
}

export interface PatchPreviewResponse {
  analysis_id: string;
  file_size: number;
  patch_count: number;
  hunks: Array<Record<string, unknown>>;
  original_sha256: string;
  patched_sha256: string;
  patched_changed: boolean;
}

export interface DebugPlanResponse {
  analysis_id: string;
  mode: string;
  steps: Array<Record<string, unknown>>;
  suggested_breakpoints: Array<Record<string, unknown>>;
  note: string;
}

export interface InstrumentationPlanRequest {
  package_name?: string;
  hooks?: Array<Record<string, unknown>>;
}

export interface InstrumentationPlanResponse {
  analysis_id: string;
  package_name?: string | null;
  hook_count: number;
  hooks: Array<Record<string, unknown>>;
  script_language: string;
  script: string;
  script_base64: string;
  note: string;
}

export interface FuzzPlanResponse {
  analysis_id: string;
  recommended_strategies: string[];
  seed_count: number;
  seeds: Array<Record<string, unknown>>;
  focus_sections: Array<Record<string, unknown>>;
  dictionary_terms: string[];
  note: string;
}

export interface AnalysisFlow {
  format: string;
  format_confidence: number;
  declared_architecture: string;
  disassembly_cpu: string;
  native_static_analysis: 'full' | 'metadata_only';
  dynamic_eligible: boolean;
}

export interface AnalysisResults {
  static?: StaticAnalysis;
  dynamic?: DynamicAnalysis;
  vulnerabilities?: Vulnerability[];
  rop_gadgets?: ROPGadget[];
  functions?: Function[];
  cfg?: ControlFlowGraph;
}

export interface StaticAnalysis {
  file_info: FileInfo;
  sections: Section[];
  imports: Import[];
  exports: Export[];
  strings: String[];
  functions: Function[];
  profile?: AnalysisProfileName;
  posture?: PlatformPosture;
  taint_flows?: TaintFlow[];
  recursive_artifacts?: RecursiveArtifact[];
  correlation?: CorrelationSummary;
  capabilities?: string[];
  indicators?: string[];
  urls?: string[];
  secrets?: Array<Record<string, unknown>>;
  binary_info?: BinaryInfo;
  metadata?: Record<string, unknown>;
  resources?: Record<string, unknown>;
  analysis_applicability?: AnalysisApplicability;
  summary_message?: string;
  /** full = disassembly+CFG+ROP; metadata_only = strings/capability scan without native ISA. */
  analysis_mode?: 'full' | 'metadata_only';
  static_analysis_note?: string;
  /** Same as results.analysis_flow when served from /static endpoint. */
  analysis_flow?: AnalysisFlow;
}

export interface FileInfo {
  format: 'pe' | 'elf' | 'apk' | 'pkg' | 'pdf' | 'office' | 'jar' | 'ipa' | 'macho' | 'script' | 'archive' | 'wasm' | 'msi' | 'iso' | 'firmware' | 'dex' | 'oat' | 'vdex' | 'unknown';
  architecture: 'x86' | 'x64' | 'arm' | 'arm64' | 'android' | 'wasm' | 'multi' | 'generic' | 'unknown';
  entry_point: number;
  base_address: number;
  file_size?: number;
}

export interface Section {
  name: string;
  address: number;
  size: number;
  permissions: string;
}

export interface Import {
  library: string;
  function: string;
  address?: number;
}

export interface Export {
  name: string;
  address: number;
}

export interface String {
  value: string;
  address: number;
  length: number;
}

export interface Function {
  name: string;
  address: number;
  size: number;
  calling_convention?: string;
}

export interface DynamicAnalysis {
  trace: TraceEntry[];
  memory_map: MemoryRegion[];
  syscalls: Syscall[];
}

export interface DynamicAnalysisResponse extends DynamicAnalysis {
  analysis_id?: string;
  applicable?: boolean;
  message?: string | null;
}

export interface BinaryInfo {
  artifact_type?: string;
  format?: string;
  architecture?: string;
  capabilities?: string[];
  indicators?: string[];
  urls?: string[];
  secrets?: Array<Record<string, unknown>>;
  metadata?: Record<string, unknown>;
  analysis_applicability?: AnalysisApplicability;
}

export interface AnalysisApplicability {
  format: string;
  artifact_label: string;
  architecture: string;
  supports_executable_analysis: boolean;
  supports_disassembly: boolean;
  supports_cfg: boolean;
  supports_functions: boolean;
  supports_dynamic_emulation: boolean;
  summary: string;
}

export interface PlatformPosture {
  platform: string;
  checks: Array<{ name: string; enabled: boolean; details?: unknown }>;
  risks: string[];
  score: number;
}

export interface TaintFlow {
  source: string;
  sink: string;
  risk: 'critical' | 'high' | 'medium' | 'low' | string;
  description: string;
}

export interface RecursiveArtifact {
  name: string;
  format: string;
  size: number;
  extension?: string;
  depth: number;
  kind?: string;
  analysis_hint?: string;
}

export interface CorrelationSummary {
  artifact_type?: string;
  tags?: string[];
  risk_factors?: string[];
  summary?: string[];
  overall_risk_score?: number;
  recursive_artifact_count?: number;
  vulnerability_count?: number;
}

export interface TraceEntry {
  address: number;
  instruction: string;
  registers?: Record<string, number>;
  memory_access?: MemoryAccess[];
}

export interface MemoryRegion {
  address: number;
  size: number;
  permissions: string;
  content?: string;
  type?: string;
  file_offset?: number;
  virtual_address?: number;
  name?: string;
}

export interface MemoryAccess {
  address: number;
  type: 'read' | 'write';
  value?: number;
}

export interface Syscall {
  number: number;
  name: string;
  arguments: any[];
  return_value?: number;
}

/**
 * confirmed    - the parsed artifact itself proves the condition.
 * needs_review - specific evidence; a reviewer must confirm reachability/intent.
 * suppressed   - capability/keyword signal; hidden by default.
 */
export type FindingConfidenceTier = 'confirmed' | 'needs_review' | 'suppressed';

export interface Vulnerability {
  type: string;
  address: number;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  description: string;
  evidence?: string;
  cwe_id?: string | null;
  recommendation?: string;
  verification?: string;
  confidence_tier?: FindingConfidenceTier;
}

export interface SandboxStatus {
  available: boolean;
  reason?: string;
  image?: string;
  docker_version?: string;
}

export interface SandboxCrash {
  type: 'reproducible_crash' | 'intermittent_crash';
  severity: string;
  description: string;
  confidence_tier: FindingConfidenceTier;
  evidence: {
    signal?: string | null;
    crash_kind?: string;
    cwe?: string;
    stack_hash?: string;
    frames?: Array<{ function: string; location?: string; address?: string }>;
    replays?: number;
    replays_crashed?: number;
    input_size?: number;
    input_b64?: string;
    input_sha256?: string;
  };
}

export interface SandboxRun {
  analysis_id?: string;
  status: 'not_run' | 'running' | 'completed' | 'error' | 'unsupported' | 'busy' | 'interrupted';
  reason?: string;
  engine?: string;
  fuzz_mode?: 'qemu' | 'non_instrumented';
  coverage_guided?: boolean;
  input_mode?: 'stdin' | 'file';
  duration_seconds?: number;
  elapsed_seconds?: number;
  execs_done?: number | null;
  saved_crashes?: number;
  unique_crashes?: number;
  crashes: SandboxCrash[];
  hardening?: string[];
  fuzzer_error?: string | null;
}

export interface ROPGadget {
  address: number;
  instructions: string[];
  classification: string;
}

export interface ControlFlowGraph {
  nodes: CFGNode[];
  edges: CFGEdge[];
  /** Present when returned from GET /binary-analysis/{id}/cfg */
  analysis_id?: string;
  basic_blocks?: number;
  edge_count?: number;
  applicable?: boolean;
  message?: string | null;
}

export interface CFGNode {
  id: string;
  address: number;
  type: 'function' | 'basic_block';
  label?: string;
}

export interface CFGEdge {
  from: string;
  to: string;
  type: 'call' | 'jump' | 'return';
}

export interface Instruction {
  address: number;
  bytes: string;
  mnemonic: string;
  operands: string[];
  length: number;
}

export interface DisassemblyResponse extends PaginatedResponse<Instruction> {
  analysis_applicability?: AnalysisApplicability;
  message?: string | null;
}

export interface FunctionsResponse {
  analysis_id: string;
  functions: Function[];
  count: number;
  applicable?: boolean;
  message?: string | null;
}

/** Request body for POST /binary-analysis/{id}/exploit (matches API ExploitGenerationRequest). */
export interface ExploitGenerationPayload {
  type: string;
  address?: number | string;
  severity?: string;
  description?: string;
  evidence?: Record<string, unknown>;
}

export interface Exploit {
  exploit_id: string;
  analysis_id?: string;
  exploit_type: string;
  poc: string;
  description: string;
  poc_language?: string;
  mitigation_bypass?: string | null;
  created_at: number | string;
  status?: string;
  success?: boolean;
  error?: string | null;
}

export interface ExploitGenerationResponse {
  status: string;
  exploit_id: string;
  exploit: unknown;
  summary: Exploit;
}

export interface CrashExploitability {
  controllable_pc: boolean;
  fault_type: 'exec' | 'write' | 'read' | 'unknown';
  exploitability: 'exploitable' | 'probably_exploitable' | 'probably_not_exploitable' | 'unknown';
  rationale: string;
}

export interface FuzzCrashRecord {
  iteration: number;
  input_hash: string;
  type: string;
  address: number;
  address_hex: string;
  registers: Record<string, number>;
  message: string;
  instructions_before_crash: number;
  crash_class: 'emulated_target' | 'emulator_failure';
  exploitability?: CrashExploitability;
}

export interface FuzzExploitabilitySummary {
  exploitable: number;
  probably_exploitable: number;
  probably_not_exploitable: number;
  unknown: number;
}

export interface FuzzResult {
  fuzz_id: string;
  status: string;
  progress: number;
  crashes: number;
  coverage: number;
  iterations: number;
  crash_records?: FuzzCrashRecord[];
  exploitability_summary?: FuzzExploitabilitySummary;
}

export interface SymbolicSatisfiablePath {
  reaches_target: boolean;
  target_address: string;
  concrete_input: Record<string, number>;
  path_constraints_count: number;
}

export interface SymbolicExecutionResult {
  status: 'completed' | 'path_limit_reached' | 'timeout' | 'unavailable' | 'error';
  error?: string;
  paths_explored: number;
  satisfiable_paths: SymbolicSatisfiablePath[];
  unsupported_at?: Array<{ reason: string; address?: number; mnemonic?: string }>;
  elapsed_seconds?: number;
}

export interface SymbolicExecutionResponse {
  analysis_id: string;
  target_address: string;
  results: SymbolicExecutionResult;
}

export interface ExploitPrimitiveSuggestion {
  available: boolean;
  message?: string;
  suggested_technique?: string;
  confidence?: 'low' | 'medium' | 'high';
  rationale?: string;
}

