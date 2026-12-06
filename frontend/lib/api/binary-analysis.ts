import { apiClient } from './client';
import {
  BinaryAnalysis,
  StaticAnalysis,
  DynamicAnalysis,
  DynamicAnalysisResponse,
  Instruction,
  MemoryRegion,
  DisassemblyResponse,
  Vulnerability,
  ROPGadget,
  Function,
  FunctionsResponse,
  ControlFlowGraph,
  Exploit,
  ExploitGenerationPayload,
  ExploitGenerationResponse,
  FuzzResult,
  SymbolicExecutionResponse,
  ExploitPrimitiveSuggestion,
  BinaryToolkitManifest,
  PseudoDecompileResponse,
  DexSummaryResponse,
  AndroidResourceSummaryResponse,
  InternalRuleRequest,
  InternalRuleScanResponse,
  SymbolRecoveryResponse,
  TypeHintsResponse,
  PatchPreviewRequest,
  PatchPreviewResponse,
  DebugPlanResponse,
  InstrumentationPlanRequest,
  InstrumentationPlanResponse,
  FuzzPlanResponse,
  PaginationParams,
  PaginatedResponse,
  SandboxStatus,
  SandboxRun,
} from '@/types';
import { asArray } from '@/lib/utils/asArray';

export type BinaryString = string | { value?: string; address?: number | string; offset?: number | string; encoding?: string; section?: string; [k: string]: unknown };
export interface BinaryStringsResponse { analysis_id: string; strings: BinaryString[]; count: number; min_length: number }

/** ADMIN/CISO auth-gate bypass demonstration. */
export interface AuthBypassDemoPayload {
  type: string;
  address: number;
  description?: string | null;
  gate_address?: number | null;
  strategy?: 'invert_conditional' | 'force_branch' | 'nop_conditional' | null;
}
export interface AuthBypassCandidate {
  strategy: string;
  address_hex: string;
  file_offset: number | null;
  length: number;
  old_hex: string;
  new_hex: string;
  disasm_before: string;
  mnemonic_before?: string | null;
  mnemonic_after?: string | null;
  rationale: string;
  exportable: boolean;
  patch?: { offset: number; hex: string };
}
export interface AuthBypassProposal {
  applicable: boolean;
  reason?: string;
  exportable?: boolean;
  export_note?: string | null;
  selected_by?: string | null;
  gate?: {
    address_hex?: string;
    file_offset?: number | null;
    offset_verified?: boolean;
    bytes_hex?: string;
    disasm?: string;
  };
  candidates: AuthBypassCandidate[];
}
export interface AuthBypassConfirmation {
  confirmation_type: string;
  impact: string;
  remediation: string[];
  selected_strategy?: string | null;
  proof: {
    original_sha256: string;
    patched_sha256?: string | null;
    byte_delta?: number | null;
    modified_build_produced: boolean;
  };
  markdown: string;
  [k: string]: unknown;
}
export interface AuthBypassDemoResponse {
  status: string;
  analysis_id: string;
  proposal: AuthBypassProposal;
  confirmation: AuthBypassConfirmation;
}
export interface BinaryImport { name?: string | null; function?: string | null; library?: string | null; module?: string | null; [k: string]: unknown }
export interface BinaryExport { name?: string; address?: number | string; ordinal?: number; [k: string]: unknown }
export interface BinarySection { name?: string; size?: number; address?: number | string; virtual_address?: number | string; flags?: string | string[]; entropy?: number; [k: string]: unknown }
export interface BinaryXref { address?: number | string; instruction?: string; operands?: unknown }
export interface BinaryXrefsResponse { analysis_id: string; target_address: string; references: BinaryXref[]; count: number }
export interface BinaryHighlight { type: string; address?: number | string; severity?: string; description?: string; name?: string }
export interface BinaryComment { comment_id: string; address: string; comment: string; user_id: string; created_at: number }
export interface BinaryBookmark { bookmark_id: string; address: string; label: string; created_at: number }
export interface BinaryAnnotation { annotation_id: string; address: string; annotation: string; annotation_type: 'note' | 'warning' | 'info' | string; user_id: string; created_at: number }
export interface FuzzStatusResponse { analysis_id: string; fuzz_id?: string; status: string; progress?: number; [k: string]: unknown }
export interface BinaryStatistics {
  analysis_id: string;
  static_analysis: Record<string, number>;
  dynamic_analysis: Record<string, number>;
  file_info: { file_path?: string | null; file_hash?: string | null; analysis_type?: string | null };
}
export interface GlobalBinaryStatistics {
  total_analyses: number;
  by_status: Record<string, number>;
  by_type: Record<string, number>;
  by_format: Record<string, number>;
  total_vulnerabilities: number;
  total_functions: number;
  total_instructions: number;
  total_file_size: number;
}
export interface CompareVulnSummary { type?: string | null; address?: number | string | null; severity?: string | null; description?: string | null }
export interface CompareFunctionSummary { name?: string | null; address?: number | string | null; size?: number | null }
export interface BinaryCompareResponse {
  analysis_id_1: string;
  analysis_id_2: string;
  differences: {
    vulnerabilities: { count_1: number; count_2: number; new: CompareVulnSummary[]; removed: CompareVulnSummary[] };
    functions: { count_1: number; count_2: number; new: CompareFunctionSummary[]; removed: CompareFunctionSummary[] };
  };
  similarity_score: number;
}

/** Single exploit detail (GET /binary-analysis/{id}/exploit/{exploit_id}); same shape as a list row plus the raw stored record. */
export interface ExploitDetail extends Exploit {
  created_at: number | string;
  updated_at?: number | string | null;
  exploit_data: Record<string, unknown>;
}

/** GET /binary-analysis/{id}/poc. `poc` is a plain PoC string for exploits saved by the current engine, or a legacy nested object. */
export interface PocResponse {
  analysis_id: string;
  exploit_id?: string;
  poc: string | Record<string, unknown>;
}

export type AdapterTool = 'ghidra' | 'rizin' | 'radare2' | 'objdump' | 'yara' | 'jadx' | 'angr';

export interface AdapterToolStatus { available: boolean; executable?: string | null; message?: string; [k: string]: unknown }
export interface AdaptersStatusResponse {
  available: boolean;
  tools: Record<AdapterTool, AdapterToolStatus>;
  debugger: { available: boolean; backend?: string | null; message?: string; [k: string]: unknown };
  message?: string;
}
export interface AdapterRunResult {
  tool: string;
  available: boolean;
  success: boolean;
  executable?: string | null;
  stdout: string;
  stderr: string;
  returncode: number | null;
  parsed: Record<string, unknown>;
  message?: string;
  reason?: string | null;
}
export interface DebuggerInspectResult {
  available: boolean;
  success?: boolean;
  backend?: string | null;
  output?: string;
  message?: string;
  [k: string]: unknown;
}

export type ShellcodeEncoding = 'xor' | 'rot' | 'base64' | 'null_elimination';

/** Body for POST /binary-analysis/shellcode/encode (router takes these as individual Body(...) fields, merged into one JSON object). */
export interface ShellcodeEncodeRequest {
  shellcode_hex: string;
  encoding?: ShellcodeEncoding;
  /** XOR/ROT key; ignored for base64 and null_elimination. */
  key?: number;
}

export interface ShellcodeEncodeResponse {
  status: string;
  encoding: ShellcodeEncoding | string;
  original_length: number;
  encoded_length: number;
  encoded_shellcode: string;
}

export type ShellcodeKind = 'reverse_shell' | 'bind_shell' | 'execve';

/** Body for POST /binary-analysis/shellcode/generate. */
export interface ShellcodeGenerateRequest {
  shellcode_type: ShellcodeKind;
  host?: string;
  port?: number;
  command?: string;
  architecture?: 'x64' | 'x86' | 'arm' | 'arm64' | string;
  platform?: 'linux' | 'windows' | string;
}

export interface ShellcodeGenerateResponse {
  status: string;
  shellcode_type: string;
  architecture: string;
  platform: string;
  shellcode: { bytes: string; length: number; description: string };
}

export interface ShellcodeTemplate {
  name: string;
  platform: string;
  architecture: string;
  description: string;
}

export interface ShellcodeTemplatesResponse {
  templates: ShellcodeTemplate[];
  count: number;
}

export interface ExecutionTraceResponse { analysis_id: string; trace: unknown[]; count: number }
export interface MemoryMapResponse {
  analysis_id: string;
  memory: { regions: MemoryRegion[]; mapped_regions: number; [k: string]: unknown };
  applicable: boolean;
  message: string | null;
}
export interface RawInstructionsResponse { items: Instruction[]; total: number; limit: number; offset: number; has_more: boolean }
export interface DirectDisassemblyResult {
  status: string;
  architecture: string;
  format: string;
  start_address: number | string;
  instructions: Array<{ address: string; bytes: string; mnemonic: string; operands: unknown; length: number }>;
  count: number;
}
export interface DirectDisassemblyRangeResult extends Omit<DirectDisassemblyResult, 'start_address'> {
  start_address: string;
  end_address: string;
}
export interface AnalysisExportResponse {
  status: string;
  analysis_id: string;
  format: string;
  data?: unknown;
  content?: string;
  download_url?: string;
}
export interface CfgGraphResponse {
  analysis_id: string;
  function_address: string | null;
  nodes: Array<{ id: string; label: string; type: string }>;
  edges: unknown[];
  node_count: number;
  edge_count: number;
}
export interface DebuggerBridgeStatus { available: boolean; backend?: string | null; message?: string; [k: string]: unknown }

export const binaryAnalysisApi = {
  /** Whether the container sandbox (Docker + sandbox image) is usable on the server. */
  async getSandboxStatus(): Promise<SandboxStatus> {
    return apiClient.get<SandboxStatus>('/binary-analysis/sandbox/status');
  },

  /** Start a real, sandboxed fuzz + replay run of the uploaded ELF. */
  async startSandboxFuzz(
    analysisId: string,
    payload: { duration_seconds: number; input_mode: 'stdin' | 'file'; seeds_b64?: string[] }
  ): Promise<{ analysis_id: string; status: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/sandbox-fuzz`, payload);
  },

  async getSandboxFuzz(analysisId: string): Promise<SandboxRun> {
    return apiClient.get<SandboxRun>(`/binary-analysis/${analysisId}/sandbox-fuzz`);
  },

  /**
   * Analyze binary file
   */
  async analyze(
    file: File | string,
    analysisType: 'static' | 'dynamic' | 'comprehensive' = 'comprehensive',
    profile: 'quick' | 'deep' | 'malware' | 'mobile' | 'firmware' | 'exploitability' = 'deep',
    onProgress?: (progress: number) => void
  ): Promise<{ analysis_id: string; status: string; progress: number }> {
    if (typeof file === 'string') {
      // file_id provided
      return apiClient.post('/binary-analysis/analyze', null, {
        params: { file_id: file, analysis_type: analysisType, profile },
      });
    } else {
      // File upload
      return apiClient.upload(
        `/binary-analysis/analyze?analysis_type=${encodeURIComponent(analysisType)}&profile=${encodeURIComponent(profile)}`,
        file,
        onProgress,
        30 * 60 * 1000
      );
    }
  },

  /**
   * List all analyses
   */
  async list(
    params?: PaginationParams & { status?: string; analysis_type?: string }
  ): Promise<PaginatedResponse<BinaryAnalysis>> {
    return apiClient.get<PaginatedResponse<BinaryAnalysis>>('/binary-analysis', { params });
  },

  /**
   * Get analysis details
   */
  async get(analysisId: string): Promise<BinaryAnalysis> {
    return apiClient.get<BinaryAnalysis>(`/binary-analysis/${analysisId}`);
  },

  /**
   * Get static analysis
   */
  async getStatic(analysisId: string): Promise<StaticAnalysis> {
    return apiClient.get<StaticAnalysis>(`/binary-analysis/${analysisId}/static`);
  },

  /**
   * Get functions
   */
  async getFunctions(analysisId: string): Promise<FunctionsResponse> {
    const response = await apiClient.get<Function[] | FunctionsResponse | { functions?: Function[] }>(
      `/binary-analysis/${analysisId}/functions`
    );
    if (Array.isArray(response)) {
      return {
        analysis_id: analysisId,
        functions: response,
        count: response.length,
        applicable: true,
        message: null,
      };
    }
    return {
      analysis_id: analysisId,
      functions: Array.isArray(response.functions) ? response.functions : [],
      count:
        typeof (response as FunctionsResponse).count === 'number'
          ? (response as FunctionsResponse).count
          : Array.isArray(response.functions)
            ? response.functions.length
            : 0,
      applicable:
        typeof (response as FunctionsResponse).applicable === 'boolean'
          ? (response as FunctionsResponse).applicable
          : true,
      message:
        typeof (response as FunctionsResponse).message === 'string'
          ? (response as FunctionsResponse).message
          : null,
    };
  },

  /**
   * Get control flow graph
   */
  async getCFG(analysisId: string): Promise<ControlFlowGraph> {
    return apiClient.get<ControlFlowGraph>(`/binary-analysis/${analysisId}/cfg`);
  },

  /**
   * Get vulnerabilities
   */
  async getVulnerabilities(analysisId: string): Promise<Vulnerability[]> {
    const response = await apiClient.get<Vulnerability[] | { vulnerabilities?: Vulnerability[] }>(
      `/binary-analysis/${analysisId}/vulnerabilities`
    );
    return asArray<Vulnerability>(response, 'vulnerabilities');
  },

  /**
   * Get ROP gadgets
   */
  async getROPGadgets(analysisId: string): Promise<ROPGadget[]> {
    const response = await apiClient.get<ROPGadget[] | { rop_gadgets?: ROPGadget[] }>(
      `/binary-analysis/${analysisId}/rop-gadgets`
    );
    return asArray<ROPGadget>(response, 'rop_gadgets');
  },

  /**
   * Get disassembly
   */
  async getDisassembly(
    analysisId: string,
    params?: { address?: number; limit?: number; offset?: number }
  ): Promise<DisassemblyResponse> {
    return apiClient.get<DisassemblyResponse>(
      `/binary-analysis/${analysisId}/disassembly`,
      { params }
    );
  },

  /**
   * Get hex view
   */
  async getHexView(
    analysisId: string,
    offset?: number,
    length?: number
  ): Promise<{ hex: string; ascii: string; offset: number }> {
    return apiClient.get(`/binary-analysis/${analysisId}/hex-view`, {
      params: { offset, length },
    });
  },

  /**
   * Internal no-dependency pseudo-C decompilation.
   */
  async pseudoDecompile(
    analysisId: string,
    params?: { address?: number; limit?: number }
  ): Promise<PseudoDecompileResponse> {
    return apiClient.get<PseudoDecompileResponse>(
      `/binary-analysis/${analysisId}/re/decompile`,
      { params }
    );
  },

  /**
   * Internal DEX/APK string/class summary.
   */
  async getDexSummary(
    analysisId: string,
    params?: { max_strings?: number }
  ): Promise<DexSummaryResponse> {
    return apiClient.get<DexSummaryResponse>(
      `/binary-analysis/${analysisId}/re/dex`,
      { params }
    );
  },

  /**
   * Internal APK resource/native-library inventory.
   */
  async getAndroidResources(
    analysisId: string,
    params?: { max_files?: number }
  ): Promise<AndroidResourceSummaryResponse> {
    return apiClient.get<AndroidResourceSummaryResponse>(
      `/binary-analysis/${analysisId}/re/android-resources`,
      { params }
    );
  },

  /**
   * Internal YARA-like string/hex rule scan.
   */
  async scanInternalRules(
    analysisId: string,
    payload: InternalRuleRequest
  ): Promise<InternalRuleScanResponse> {
    return apiClient.post<InternalRuleScanResponse>(
      `/binary-analysis/${analysisId}/re/rules`,
      payload
    );
  },

  /**
   * Internal symbol recovery.
   */
  async getSymbols(analysisId: string): Promise<SymbolRecoveryResponse> {
    return apiClient.get<SymbolRecoveryResponse>(
      `/binary-analysis/${analysisId}/re/symbols`
    );
  },

  /**
   * Internal type/prototype hints.
   */
  async getTypeHints(analysisId: string): Promise<TypeHintsResponse> {
    return apiClient.get<TypeHintsResponse>(
      `/binary-analysis/${analysisId}/re/types`
    );
  },

  /**
   * Preview byte patches without modifying the stored original.
   */
  async previewPatch(
    analysisId: string,
    payload: PatchPreviewRequest
  ): Promise<PatchPreviewResponse> {
    return apiClient.post<PatchPreviewResponse>(
      `/binary-analysis/${analysisId}/re/patch-preview`,
      payload
    );
  },

  /**
   * Export a patched artifact without modifying the stored original.
   */
  async exportPatch(
    analysisId: string,
    payload: PatchPreviewRequest
  ): Promise<Blob> {
    const response = await apiClient.getInstance().post(
      `/binary-analysis/${analysisId}/re/patch-export`,
      payload,
      { responseType: 'blob' }
    );
    return response.data;
  },

  /**
   * ADMIN/CISO only: demonstrate that a confirmed client-side auth / API-panel
   * gate can be bypassed by a byte patch, and return a CISO confirmation brief.
   * Produces no file — just the proposal, before/after disassembly and proof hashes.
   */
  async authBypassDemo(
    analysisId: string,
    payload: AuthBypassDemoPayload
  ): Promise<AuthBypassDemoResponse> {
    return apiClient.post<AuthBypassDemoResponse>(
      `/binary-analysis/${analysisId}/re/auth-bypass-demo`,
      payload
    );
  },

  /**
   * ADMIN/CISO only: download the modified ("modded") build that demonstrates
   * the auth-gate bypass. Operates on a copy; never overwrites the original.
   */
  async authBypassExport(
    analysisId: string,
    payload: AuthBypassDemoPayload
  ): Promise<Blob> {
    const response = await apiClient.getInstance().post(
      `/binary-analysis/${analysisId}/re/auth-bypass-export`,
      payload,
      { responseType: 'blob' }
    );
    return response.data;
  },

  /**
   * Static debugger-style step plan.
   */
  async getDebugPlan(
    analysisId: string,
    params?: { address?: number; steps?: number }
  ): Promise<DebugPlanResponse> {
    return apiClient.get<DebugPlanResponse>(
      `/binary-analysis/${analysisId}/re/debug-plan`,
      { params }
    );
  },

  /**
   * Generate a Frida-compatible runtime instrumentation plan/script.
   */
  async getInstrumentationPlan(
    analysisId: string,
    payload: InstrumentationPlanRequest = {}
  ): Promise<InstrumentationPlanResponse> {
    return apiClient.post<InstrumentationPlanResponse>(
      `/binary-analysis/${analysisId}/re/instrumentation-plan`,
      payload
    );
  },

  /**
   * Get corpus/dictionary/focus recommendations for deeper fuzzing.
   */
  async getFuzzPlan(analysisId: string): Promise<FuzzPlanResponse> {
    return apiClient.get<FuzzPlanResponse>(
      `/binary-analysis/${analysisId}/re/fuzz-plan`
    );
  },

  /**
   * Generate exploit from a concrete vulnerability (type, address, evidence).
   */
  async generateExploit(
    analysisId: string,
    payload: ExploitGenerationPayload
  ): Promise<ExploitGenerationResponse> {
    return apiClient.post<ExploitGenerationResponse>(
      `/binary-analysis/${analysisId}/exploit`,
      payload
    );
  },

  /** Generate a real Android PoC (adb/MITM/WebView) for an APK finding and save it as an exploit. */
  async generateAndroidExploit(
    analysisId: string,
    payload: { type: string; component?: string | null }
  ): Promise<{ status: string; exploit_id: string; poc: Record<string, unknown>; summary: Record<string, unknown> }> {
    return apiClient.post(`/binary-analysis/${analysisId}/android-exploit`, payload);
  },

  /**
   * Start fuzzing
   */
  async startFuzzing(
    analysisId: string,
    config: { strategy: string; max_iterations?: number; mutations?: any }
  ): Promise<{ fuzz_id: string; status: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/fuzz`, config);
  },

  /**
   * Get fuzzing results
   */
  async getFuzzingResults(analysisId: string, fuzzId?: string): Promise<FuzzResult> {
    const response = await apiClient.get<any>(`/binary-analysis/${analysisId}/fuzz/results`, {
      params: { fuzz_id: fuzzId },
    });
    const results = response?.results ?? {};
    return {
      fuzz_id: response?.fuzz_id ?? fuzzId ?? '',
      status: results?.status ?? 'unknown',
      progress: typeof results?.progress === 'number' ? results.progress : 1,
      crashes: Array.isArray(results?.crashes) ? results.crashes.length : (results?.crashes ?? 0),
      coverage: results?.coverage?.coverage_percentage ?? 0,
      iterations: results?.iterations ?? 0,
      crash_records: Array.isArray(results?.crashes) ? results.crashes : undefined,
      exploitability_summary: results?.exploitability_summary,
    };
  },

  /**
   * Symbolically explore the fuzzed code window for a concrete input proven
   * to reach `targetAddress` (typically a crash address from getFuzzingResults).
   * Requires z3-solver on the backend; a status of "unavailable" means the
   * dependency isn't installed, not that the request failed.
   */
  async runSymbolicExecution(
    analysisId: string,
    targetAddress: string,
    options?: { maxPaths?: number; timeoutSeconds?: number }
  ): Promise<SymbolicExecutionResponse> {
    return apiClient.post(`/binary-analysis/${analysisId}/symbolic-execution`, {
      target_address: targetAddress,
      max_paths: options?.maxPaths ?? 32,
      timeout_seconds: options?.timeoutSeconds ?? 20.0,
    });
  },

  /**
   * Advisory-only: ask the local LLM to suggest a candidate exploitation
   * strategy for a fuzzer crash + its ExploitabilityScorer classification.
   * Does not build or execute anything itself.
   */
  async suggestExploitPrimitive(
    crash: Record<string, unknown>,
    exploitability: Record<string, unknown>
  ): Promise<ExploitPrimitiveSuggestion> {
    return apiClient.post('/local-llm/exploit-primitive/suggest', { crash, exploitability });
  },

  /** Extracted strings (GET /binary-analysis/{id}/strings). Entries may be plain strings or objects. */
  async getStrings(analysisId: string, minLength = 4): Promise<BinaryStringsResponse> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/strings`, { params: { min_length: minLength } });
    return {
      analysis_id: r?.analysis_id ?? analysisId,
      strings: Array.isArray(r?.strings) ? r.strings : [],
      count: typeof r?.count === 'number' ? r.count : Array.isArray(r?.strings) ? r.strings.length : 0,
      min_length: r?.min_length ?? minLength,
    };
  },

  async getImports(analysisId: string): Promise<{ analysis_id: string; imports: BinaryImport[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/imports`);
    const imports = Array.isArray(r?.imports) ? r.imports : [];
    return { analysis_id: analysisId, imports, count: typeof r?.count === 'number' ? r.count : imports.length };
  },

  async getExports(analysisId: string): Promise<{ analysis_id: string; exports: BinaryExport[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/exports`);
    const exports = Array.isArray(r?.exports) ? r.exports : [];
    return { analysis_id: analysisId, exports, count: typeof r?.count === 'number' ? r.count : exports.length };
  },

  async getSections(analysisId: string): Promise<{ analysis_id: string; sections: BinarySection[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/sections`);
    const sections = Array.isArray(r?.sections) ? r.sections : [];
    return { analysis_id: analysisId, sections, count: typeof r?.count === 'number' ? r.count : sections.length };
  },

  /** Cross-references: instructions whose operands reference `address` (decimal int on the wire). */
  async getXrefs(analysisId: string, address: number): Promise<BinaryXrefsResponse> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/xrefs`, { params: { address } });
    const references = Array.isArray(r?.references) ? r.references : [];
    return {
      analysis_id: analysisId,
      target_address: r?.target_address ?? '0x' + address.toString(16),
      references,
      count: typeof r?.count === 'number' ? r.count : references.length,
    };
  },

  /** Highlights (vulnerabilities + first 50 functions) used to seed the xref/notes pickers. */
  async getHighlights(analysisId: string): Promise<{ analysis_id: string; highlights: BinaryHighlight[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/highlights`);
    const highlights = Array.isArray(r?.highlights) ? r.highlights : [];
    return { analysis_id: analysisId, highlights, count: typeof r?.count === 'number' ? r.count : highlights.length };
  },

  async getComments(analysisId: string, address?: number): Promise<{ comments: BinaryComment[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/comments`, { params: address != null ? { address } : undefined });
    const comments = Array.isArray(r?.comments) ? r.comments : [];
    return { comments, count: typeof r?.count === 'number' ? r.count : comments.length };
  },

  async addComment(analysisId: string, address: number, comment: string): Promise<{ status: string; comment_id: string; address: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/comments`, { address, comment });
  },

  async getBookmarks(analysisId: string): Promise<{ bookmarks: BinaryBookmark[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/bookmarks`);
    const bookmarks = Array.isArray(r?.bookmarks) ? r.bookmarks : [];
    return { bookmarks, count: typeof r?.count === 'number' ? r.count : bookmarks.length };
  },

  async addBookmark(analysisId: string, address: number, label?: string): Promise<{ status: string; bookmark_id: string; address: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/bookmarks`, { address, label: label || null });
  },

  /** Annotate an instruction. The backend has no list endpoint for annotations, only create. */
  async annotate(
    analysisId: string,
    address: number,
    annotation: string,
    annotationType: 'note' | 'warning' | 'info' = 'note'
  ): Promise<{ status: string; annotation_id: string; address: string; message: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/annotate`, {
      address,
      annotation,
      annotation_type: annotationType,
    });
  },

  /** Per-analysis counters (static + dynamic). */
  async getStatistics(analysisId: string): Promise<BinaryStatistics> {
    return apiClient.get<BinaryStatistics>(`/binary-analysis/${analysisId}/statistics`);
  },

  /** Annotations saved for this analysis (GET /{id}/annotations). Persists across sessions/refreshes. */
  async getAnnotations(analysisId: string, address?: number): Promise<{ annotations: BinaryAnnotation[]; count: number }> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/annotations`, { params: address != null ? { address } : undefined });
    const annotations = Array.isArray(r?.annotations) ? r.annotations : [];
    return { annotations, count: typeof r?.count === 'number' ? r.count : annotations.length };
  },

  /** Pause a running analysis. */
  async pause(analysisId: string): Promise<{ status: string; message: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/pause`, {});
  },

  /** Resume a paused analysis. */
  async resume(analysisId: string): Promise<{ status: string; message: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/resume`, {});
  },

  /** Clone an existing (typically completed) analysis into a new independent record. */
  async clone(analysisId: string): Promise<{ status: string; original_analysis_id: string; new_analysis_id: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/clone`, {});
  },

  /** Manual fuzz run status (separate from the automatic-pipeline results in getFuzzingResults). */
  async getFuzzStatus(analysisId: string): Promise<FuzzStatusResponse> {
    return apiClient.get(`/binary-analysis/${analysisId}/fuzz/status`);
  },

  async pauseFuzzing(analysisId: string): Promise<{ status: string; message: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/fuzz/pause`, {});
  },

  async resumeFuzzing(analysisId: string): Promise<{ status: string; message: string }> {
    return apiClient.post(`/binary-analysis/${analysisId}/fuzz/resume`, {});
  },

  /**
   * Compare with another analysis. The route takes a single un-embedded Body param,
   * so the request body is the bare JSON string of the other analysis id.
   */
  async compare(analysisId: string, otherId: string): Promise<BinaryCompareResponse> {
    return apiClient.post<BinaryCompareResponse>(
      `/binary-analysis/${analysisId}/compare`,
      JSON.stringify(otherId),
      { headers: { 'Content-Type': 'application/json' } }
    );
  },

  /** Download the report as a file (pdf | html | json). */
  async downloadReport(analysisId: string, format: 'pdf' | 'html' | 'json'): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/binary-analysis/${analysisId}/download`, {
      params: { format },
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Get dynamic analysis
   */
  async getDynamic(analysisId: string): Promise<DynamicAnalysisResponse> {
    const response = await apiClient.get<any>(`/binary-analysis/${analysisId}/dynamic`);
    return {
      analysis_id: response?.analysis_id ?? analysisId,
      trace: Array.isArray(response?.trace) ? response.trace : [],
      memory_map: Array.isArray(response?.memory_map) ? response.memory_map : [],
      syscalls: Array.isArray(response?.syscalls) ? response.syscalls : [],
      applicable: typeof response?.applicable === 'boolean' ? response.applicable : true,
      message: typeof response?.message === 'string' ? response.message : null,
    };
  },

  /**
   * Get exploits
   */
  async getExploits(analysisId: string): Promise<Exploit[]> {
    const response = await apiClient.get<Exploit[] | { exploits?: Exploit[] }>(
      `/binary-analysis/${analysisId}/exploits`
    );
    return asArray<Exploit>(response, 'exploits');
  },

  /**
   * Get analysis progress
   */
  async getProgress(analysisId: string): Promise<{
    analysis_id: string;
    status: string;
    percentage: number;
    stage: string;
    stage_message: string;
    progress_details: any;
    statistics: any;
  }> {
    return apiClient.get(`/binary-analysis/${analysisId}/progress`);
  },

  /**
   * Get analysis progress summary (simplified)
   */
  async getProgressSummary(analysisId: string): Promise<{
    analysis_id: string;
    percentage: number;
    message: string;
    status: string;
    stage: string;
  }> {
    return apiClient.get(`/binary-analysis/${analysisId}/progress/summary`);
  },

  /**
   * Delete analysis
   */
  async delete(analysisId: string): Promise<void> {
    return apiClient.delete(`/binary-analysis/${analysisId}`);
  },

  /**
   * Delete several analyses in one call. Each id is still ownership-checked server-side;
   * see `failed` for any that were skipped. The route takes a single un-embedded Body
   * param, so the request body is the bare JSON array of ids (same pattern as `compare`).
   */
  async bulkDelete(analysisIds: string[]): Promise<{ status: string; deleted: string[]; failed: { analysis_id: string; error: string }[]; deleted_count: number; failed_count: number }> {
    return apiClient.post(
      '/binary-analysis/bulk/delete',
      JSON.stringify(analysisIds),
      { headers: { 'Content-Type': 'application/json' } }
    );
  },

  /** Statistics across every analysis the caller can see (admins see all; others see their own). */
  async getGlobalStatistics(): Promise<GlobalBinaryStatistics> {
    return apiClient.get<GlobalBinaryStatistics>('/binary-analysis/statistics');
  },

  async exportPdf(analysisId: string): Promise<Blob> {
    const response = await apiClient.getInstance().get(`/binary-analysis/${analysisId}/download`, {
      params: { format: 'pdf' },
      responseType: 'blob',
    });
    return response.data;
  },

  /**
   * Get binary-analysis toolkit coverage summary
   */
  async getToolkit(): Promise<BinaryToolkitManifest> {
    return apiClient.get<BinaryToolkitManifest>('/binary-analysis/toolkit');
  },

  /** PATH/install availability for the optional external adapters (Ghidra, rizin, radare2, objdump, yara, jadx, angr) and the gdb/lldb bridge. */
  async getAdaptersStatus(): Promise<AdaptersStatusResponse> {
    return apiClient.get<AdaptersStatusResponse>('/binary-analysis/adapters/status');
  },

  /**
   * Run an optional external tool adapter against THIS analysis's own stored
   * artifact. The server resolves the file path itself - no raw filesystem
   * path is ever sent from the browser. Returns available:false (not an
   * error) when the tool isn't installed on the server image.
   */
  async runAdapter(analysisId: string, tool: AdapterTool, options: Record<string, unknown> = {}): Promise<AdapterRunResult> {
    return apiClient.post<AdapterRunResult>(`/binary-analysis/${analysisId}/adapters/run`, { tool, options });
  },

  /** Batch-inspect this analysis's own stored artifact with gdb/lldb when installed on the server. */
  async debugInspect(analysisId: string, commands?: string[]): Promise<DebuggerInspectResult> {
    return apiClient.post<DebuggerInspectResult>(`/binary-analysis/${analysisId}/debug/inspect`, { commands: commands || null });
  },

  /** Get a single saved exploit's full detail (GET /{id}/exploit/{exploit_id}). */
  async getExploitDetail(analysisId: string, exploitId: string): Promise<ExploitDetail> {
    return apiClient.get<ExploitDetail>(`/binary-analysis/${analysisId}/exploit/${exploitId}`);
  },

  /** Get the PoC for an analysis, optionally for one specific saved exploit. */
  async getPoc(analysisId: string, exploitId?: string): Promise<PocResponse> {
    return apiClient.get<PocResponse>(`/binary-analysis/${analysisId}/poc`, {
      params: exploitId ? { exploit_id: exploitId } : undefined,
    });
  },

  /**
   * Encode raw shellcode bytes (hex) with a simple local encoder (xor | rot | base64 |
   * null_elimination). Local artifact transform only - does not execute or send anything.
   */
  async encodeShellcode(payload: ShellcodeEncodeRequest): Promise<ShellcodeEncodeResponse> {
    return apiClient.post<ShellcodeEncodeResponse>('/binary-analysis/shellcode/encode', payload);
  },

  /**
   * Generate shellcode bytes directly from a template (reverse_shell | bind_shell | execve).
   * Returns bytes only; this does not open a connection or execute anything itself.
   */
  async generateShellcode(payload: ShellcodeGenerateRequest): Promise<ShellcodeGenerateResponse> {
    return apiClient.post<ShellcodeGenerateResponse>('/binary-analysis/shellcode/generate', payload);
  },

  /** List bundled shellcode templates, optionally filtered by platform/architecture. */
  async listShellcodeTemplates(params?: { platform?: string; architecture?: string }): Promise<ShellcodeTemplatesResponse> {
    return apiClient.get<ShellcodeTemplatesResponse>('/binary-analysis/shellcode/templates', { params });
  },

  /** Dedicated execution trace (dynamic_analysis.trace only - no memory/syscalls payload). */
  async getExecutionTrace(analysisId: string): Promise<ExecutionTraceResponse> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/trace`);
    const trace = Array.isArray(r?.trace) ? r.trace : [];
    return { analysis_id: r?.analysis_id ?? analysisId, trace, count: typeof r?.count === 'number' ? r.count : trace.length };
  },

  /** Canonical memory map (works even without a dynamic emulation run; see getDynamic for the raw trace-coupled view). */
  async getMemoryMap(analysisId: string): Promise<MemoryMapResponse> {
    const r = await apiClient.get<any>(`/binary-analysis/${analysisId}/memory`);
    const regions = Array.isArray(r?.memory?.regions) ? r.memory.regions : [];
    return {
      analysis_id: r?.analysis_id ?? analysisId,
      memory: { ...(r?.memory || {}), regions, mapped_regions: typeof r?.memory?.mapped_regions === 'number' ? r.memory.mapped_regions : regions.length },
      applicable: typeof r?.applicable === 'boolean' ? r.applicable : true,
      message: typeof r?.message === 'string' ? r.message : null,
    };
  },

  /** Raw stored instructions only - unlike getDisassembly, never attempts on-demand recovery from the uploaded file. */
  async getRawInstructions(analysisId: string, params?: { limit?: number; offset?: number }): Promise<RawInstructionsResponse> {
    return apiClient.get<RawInstructionsResponse>(`/binary-analysis/${analysisId}/instructions`, { params });
  },

  /**
   * Disassemble an uploaded file directly, without creating a stored analysis. Needs
   * scans:create (the same permission as starting any new scan/analysis).
   */
  async disassembleDirect(
    file: File,
    options?: { address?: number; limit?: number; architecture?: string }
  ): Promise<DirectDisassemblyResult> {
    const form = new FormData();
    form.append('file', file);
    const body = {
      address: options?.address ?? 0,
      limit: options?.limit ?? 1000,
      architecture: options?.architecture ?? 'auto',
    };
    Object.entries(body).forEach(([k, v]) => form.append(k, String(v)));
    return apiClient.post<DirectDisassemblyResult>('/binary-analysis/disassemble', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
  },

  /** Disassemble a specific address range of an uploaded file directly (no stored analysis). */
  async disassembleRange(
    file: File,
    startAddress: number,
    endAddress: number,
    architecture: string = 'auto'
  ): Promise<DirectDisassemblyRangeResult> {
    const form = new FormData();
    form.append('file', file);
    form.append('start_address', String(startAddress));
    form.append('end_address', String(endAddress));
    form.append('architecture', architecture);
    return apiClient.post<DirectDisassemblyRangeResult>('/binary-analysis/disassemble/range', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
  },

  /** Inline export (json embeds the full stored record; pdf/html return generated report content/body, not a blob - see downloadReport for the file download). */
  async exportAnalysis(analysisId: string, format: 'json' | 'pdf' | 'html' = 'json'): Promise<AnalysisExportResponse> {
    return apiClient.get<AnalysisExportResponse>(`/binary-analysis/${analysisId}/export`, { params: { format } });
  },

  /** Lightweight node-only function graph (no edges yet on the backend); see getCFG for the full control-flow graph. */
  async getGraph(analysisId: string, functionAddress?: number): Promise<CfgGraphResponse> {
    return apiClient.get<CfgGraphResponse>(`/binary-analysis/${analysisId}/graph`, {
      params: functionAddress != null ? { function_address: functionAddress } : undefined,
    });
  },

  /** gdb/lldb bridge availability on the server (never fakes success). Not analysis-specific. */
  async getDebuggerBridgeStatus(): Promise<DebuggerBridgeStatus> {
    return apiClient.get<DebuggerBridgeStatus>('/binary-analysis/debug/status');
  },
};

