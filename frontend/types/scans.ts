/**
 * Scan-related types
 */

/** Optional host labelling (stored in config.target_context; not used to route traffic). */
export interface ScanTargetContext {
  host_ip?: string;
  host_mac?: string;
  label?: string;
}

// Backend response format
export interface ScanResponse {
  job_id: string;
  target: string;
  state: string;
  created_at: number;
  updated_at: number;
  progress: Record<string, any>;
  stats: Record<string, any>;
  target_context?: ScanTargetContext | null;
  /** True when server returned an existing active scan for the same target (HTTP 200). */
  reused_existing?: boolean;
}

// Frontend format (normalized)
export interface Scan {
  id: string;
  target: string;
  status: 'pending' | 'running' | 'completed' | 'paused' | 'failed' | 'cancelled';
  progress: number; // Percentage from progress object
  progressData?: Record<string, any>; // Full progress object
  findings_count?: number;
  created_at: string;
  updated_at: string;
  started_at?: string;
  completed_at?: string;
  config?: ScanConfig;
  scope?: ScanScope;
  stats?: ScanStats;
  target_context?: ScanTargetContext | null;
  /** Set when API returned HTTP 200 with an existing active job for the same target. */
  reused_existing?: boolean;
}

// Helper to convert backend response to frontend format
export function mapScanResponse(response: ScanResponse): Scan {
  // Calculate progress percentage based on phases
  let progressPercent = 0;
  if (typeof response.progress === 'object' && response.progress !== null) {
    const phase = response.progress.phase || 'pending';
    const phases = ['pending', 'discovery', 'attack', 'detection', 'exploitation', 'reporting', 'completed'];
    const phaseIndex = phases.indexOf(phase);
    
    if (phaseIndex >= 0) {
      // Base progress from phase (each phase is ~16.67% of total)
      progressPercent = (phaseIndex / (phases.length - 1)) * 100;
      
      // If phase has sub-progress, adjust
      if (phase === 'discovery' && response.progress.discovery?.status === 'completed') {
        progressPercent = 16.67;
      } else if (phase === 'attack' && response.progress.attack?.status === 'completed') {
        progressPercent = 33.33;
      } else if (phase === 'detection' && response.progress.detection?.status === 'completed') {
        progressPercent = 50;
      } else if (phase === 'exploitation' && response.progress.exploitation?.status === 'completed') {
        progressPercent = 66.67;
      } else if (phase === 'reporting' && response.progress.reporting?.status === 'completed') {
        progressPercent = 83.33;
      } else if (phase === 'completed' || response.state === 'completed') {
        progressPercent = 100;
      }
    }
    
    // Override if explicit percentage exists
    if (response.progress.percentage !== undefined) {
      progressPercent = response.progress.percentage;
    } else if (response.progress.percent !== undefined) {
      progressPercent = response.progress.percent;
    }
  }

  const findingsCount = response.stats?.findings_count || response.stats?.total_findings || 0;

  return {
    id: response.job_id,
    target: response.target,
    status: response.state as Scan['status'],
    progress: Math.round(progressPercent),
    progressData: response.progress,
    findings_count: findingsCount,
    created_at: new Date(response.created_at * 1000).toISOString(),
    updated_at: new Date(response.updated_at * 1000).toISOString(),
    stats: response.stats as ScanStats,
    target_context: response.target_context,
    reused_existing: response.reused_existing,
  };
}

export interface ScanConfig {
  depth?: number;
  rate_limit?: number;
  modules?: string[];
  profile?: 'passive' | 'active-safe' | 'quick' | 'balanced' | 'authenticated' | 'comprehensive' | 'deep' | 'owasp-full';
  [key: string]: any;
}

export interface ScanScope {
  include?: string[];
  exclude?: string[];
  [key: string]: any;
}

export interface ScanStats {

  total_tests?: number;
  completed_tests?: number;
  failed_tests?: number;
  findings_by_severity?: Record<string, number>;
  [key: string]: any; // Allow additional properties from backend
}

export interface ScanEndpointSummary {
  url: string;
  method: string;
  parameters: string[];
  parameter_count: number;
  context?: string;
  source?: string;
  priority?: number | null;
}

export interface ScanTimelineEvent {
  job_id: string;
  level: string;
  message: string;
  created_at: number;
}

export interface ScanDetail {
  job_id: string;
  target: string;
  state: string;
  created_at: number;
  updated_at: number;
  progress: Record<string, any>;
  stats: Record<string, any>;
  target_context?: ScanTargetContext | null;
  findings_count: number;
  findings: any[];
  phases: Array<{
    key: string;
    label: string;
    status: string;
    summary: string;
  }>;
  timeline: ScanTimelineEvent[];
  discovery: {
    pages: Array<{
      url: string;
      depth: number;
      status_code: number;
      links: number;
      forms: number;
      scripts: number;
      title?: string | null;
    }>;
    pages_crawled: number;
  };
  endpoints: {
    discovered: ScanEndpointSummary[];
    tested: ScanEndpointSummary[];
    current?: ScanEndpointSummary | null;
    current_url?: string;
    total_discovered: number;
    total_tested: number;
    methods: Record<string, number>;
    sources: Record<string, number>;
  };
  coverage: {
    tests_executed: number;
    total_tests: number;
    findings_count: number;
    severity_breakdown: Record<string, number>;
  };
  ai_scan_review?: {
    available?: boolean;
    provider?: string;
    professional_summary?: string;
    high_value_retests?: Array<Record<string, any>>;
    pocx_notes?: string[];
    false_positive_notes?: string[];
    final_verdict?: string;
    message?: string;
  };
  pocx_summary?: {
    generated?: number;
    verified?: number;
    schema_version?: string;
  };
  pocx_pack?: {
    schema_version: string;
    target: string;
    generated: number;
    verified?: number;
    cards: Array<Record<string, any>>;
  } | null;
  endpoint_traces: Record<string, Array<{
    finding_index: number;
    finding_id: string;
    vulnerability: string;
    severity: string;
    confidence: number;
    parameter?: string;
    payload?: string;
    request: {
      method: string;
      url: string;
      headers?: Record<string, any>;
      body?: string;
    };
    response: {
      status_code?: number;
      headers?: Record<string, any>;
      body?: string;
    };
    evidence?: Record<string, any>;
  }>>;
}

export interface CreateScanRequest {
  target: string;
  config?: ScanConfig;
  scope?: ScanScope;
  depth?: number;
  rate_limit?: number;
}

export interface ScanFilters {
  status?: string[];
  search?: string;
  /** ISO date string (YYYY-MM-DD) */
  date_from?: string;
  date_to?: string;
  [key: string]: any;
}
