import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';
import { tenantConfig } from './tenant';

export interface DfdNode {
  id: string;
  label: string;
  kind: string;
  zone: string;
  criticality: string;
  capability_tags?: string[];
  evidence?: boolean;
}

export interface DfdEdge {
  source: string;
  target: string;
  label: string;
  protocol: string;
  boundary: string;
}

export interface StrideThreat {
  id: string;
  stride: string;
  asset: string;
  boundary: string;
  scenario: string;
  business_impact: string;
  required_controls: string[];
  mitre_techniques: MitreTechnique[];
  context_tags?: string[];
  status: string;
  level?: 'architecture' | 'element';
  element_id?: string;
  element_kind?: string;
}
export interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic_id?: string;
  tactic_name?: string;
  description?: string;
  selection_score: number;
  tag_score?: number;
  semantic_score?: number;
  matched_tags: string[];
}

export interface PastaStage {
  stage: number;
  name: string;
  output: string[];
}

export interface FinancialExposure {
  currency: string;
  annual_likelihood: number;
  records_at_risk: number;
  single_loss_expectancy: number;
  annualized_loss_expectancy: number;
  calibration_note: string;
}

export interface RiskRegisterItem {
  risk_id: string;
  title: string;
  score: number;
  likelihood: number;
  impact: number;
  severity: 'low' | 'medium' | 'high' | 'critical';
  rationale: string;
  financial_exposure: FinancialExposure;
  status: string;
  linked_threat_id: string;
  validation: string;
}

export interface AbuseCase {
  id: string;
  title: string;
  actor: string;
  path: string;
  target_assets: string[];
  must_validate: string[];
}

export interface ControlMatrixItem {
  control: string;
  covers_stride: string[];
  threat_ids: string[];
  evidence_required: string[];
}

export interface ValidationBacklogItem {
  id: string;
  title: string;
  source: string;
  linked_id: string;
  test_type: string;
  automation_ready: boolean;
  manual_gate: boolean;
  evidence: string[];
}

export interface CveCorrelationMatch {
  cve_id: string;
  matched_component: string;
  detected_versions?: string[];
  version_grounded?: boolean;
  severity?: string;
  cvss_score?: number;
  title?: string;
}

export interface SaaSThreatModel {
  id: string;
  intake_id: string;
  name: string;
  status: string;
  methodology: {
    stride: string[];
    pasta: string;
    mitre_attack: string;
  };
  dfd: {
    nodes: DfdNode[];
    edges: DfdEdge[];
    canonical_flow: string[];
  };
  trust_boundaries: Array<Record<string, string>>;
  stride_threats: StrideThreat[];
  pasta_stages: PastaStage[];
  mitre_mappings: Array<Record<string, string>>;
  risk_register: RiskRegisterItem[];
  abuse_cases: AbuseCase[];
  control_matrix: ControlMatrixItem[];
  validation_backlog: ValidationBacklogItem[];
  cve_correlation: CveCorrelationMatch[];
  assumptions: string[];
  previous_model_id?: string | null;
  version: number;
  generation_context: {
    catalog_version?: string;
    catalog_source?: string;
    capability_tags?: string[];
    generated_at?: number;
    mode?: 'template' | 'evidence';
    evidence?: {
      available?: boolean;
      dfd_source?: string;
      root_targets?: string[];
      asset_stats?: { total?: number; by_type?: Record<string, number>; high_or_critical?: number; max_risk?: number };
      detected_components?: string[];
      detected_versions?: string[];
      reconciliation?: { observed_not_declared?: string[]; declared_not_observed?: string[]; notes?: string[] };
      note?: string | null;
    };
    validation_summary?: Record<string, number>;
  };
  created_at: number;
  updated_at: number;
}

/**
 * Fill every list the detail page iterates with an array, so a model saved by
 * an older generator (or a partial response) renders instead of crashing.
 */
function normalizeThreatModel(raw: SaaSThreatModel): SaaSThreatModel {
  const m = (raw && typeof raw === 'object' ? raw : {}) as SaaSThreatModel;
  return {
    ...m,
    dfd: {
      ...m.dfd,
      nodes: asArray<DfdNode>(m.dfd?.nodes),
      edges: asArray<DfdEdge>(m.dfd?.edges),
      canonical_flow: asArray<string>(m.dfd?.canonical_flow),
    },
    stride_threats: asArray<StrideThreat>(m.stride_threats).map((t) => ({
      ...t,
      required_controls: asArray<string>(t.required_controls),
      mitre_techniques: asArray<MitreTechnique>(t.mitre_techniques).map((tech) => ({
        ...tech,
        matched_tags: asArray<string>(tech.matched_tags),
      })),
    })),
    pasta_stages: asArray<PastaStage>(m.pasta_stages).map((p) => ({ ...p, output: asArray<string>(p.output) })),
    risk_register: asArray<RiskRegisterItem>(m.risk_register),
    abuse_cases: asArray<AbuseCase>(m.abuse_cases).map((a) => ({
      ...a,
      target_assets: asArray<string>(a.target_assets),
      must_validate: asArray<string>(a.must_validate),
    })),
    control_matrix: asArray<ControlMatrixItem>(m.control_matrix).map((c) => ({
      ...c,
      covers_stride: asArray<string>(c.covers_stride),
      threat_ids: asArray<string>(c.threat_ids),
      evidence_required: asArray<string>(c.evidence_required),
    })),
    validation_backlog: asArray<ValidationBacklogItem>(m.validation_backlog).map((v) => ({
      ...v,
      evidence: asArray<string>(v.evidence),
    })),
    cve_correlation: asArray<CveCorrelationMatch>(m.cve_correlation),
    assumptions: asArray<string>(m.assumptions),
    generation_context: m.generation_context ?? {},
  };
}

export interface MitreCatalogStatus {
  source: string;
  technique_count: number;
  catalog_version: string;
}

export interface MitreCatalogSyncResult {
  status: 'ok' | 'failed';
  technique_count?: number;
  error?: string;
  duration_seconds: number;
}

export const saasThreatModelsApi = {
  async catalogStatus(): Promise<MitreCatalogStatus> {
    return apiClient.get('/saas-threat-models/mitre-catalog/status');
  },

  /** Downloads the official feed server-side (the server allows itself 180 s). */
  async syncCatalog(): Promise<MitreCatalogSyncResult> {
    return apiClient.post('/saas-threat-models/mitre-catalog/sync', {}, { timeout: 200_000 });
  },

  async list(params?: { intake_id?: string; limit?: number; offset?: number }): Promise<SaaSThreatModel[]> {
    return apiClient.get<SaaSThreatModel[]>('/saas-threat-models', tenantConfig({ params })).then((res) => asArray<SaaSThreatModel>(res));
  },

  async generate(data: { intake_id: string; name?: string; status?: string; use_evidence?: boolean }): Promise<SaaSThreatModel> {
    return apiClient.post<SaaSThreatModel>('/saas-threat-models/generate', data, tenantConfig());
  },

  async delete(id: string): Promise<{ status: string; model_id: string }> {
    return apiClient.delete(`/saas-threat-models/${id}`, tenantConfig());
  },
  async get(id: string): Promise<SaaSThreatModel> {
    return apiClient.get<SaaSThreatModel>(`/saas-threat-models/${id}`, tenantConfig()).then(normalizeThreatModel);
  },
  async history(id: string): Promise<SaaSThreatModel[]> { return apiClient.get(`/saas-threat-models/${id}/history`, tenantConfig()).then((res) => asArray<SaaSThreatModel>(res)); },

  async freshness(id: string): Promise<ModelFreshness> {
    return apiClient.get<ModelFreshness>(`/saas-threat-models/${id}/freshness`, tenantConfig());
  },
  async setThreatStatus(id: string, threatId: string, status: ThreatStatus, note?: string): Promise<SaaSThreatModel> {
    return apiClient.post<SaaSThreatModel>(`/saas-threat-models/${id}/threats/${threatId}/status`, { status, note }, tenantConfig()).then(normalizeThreatModel);
  },
  async validateThreat(id: string, threatId: string): Promise<ThreatValidationResult> {
    return apiClient.post<ThreatValidationResult>(`/saas-threat-models/${id}/threats/${threatId}/validate`, {}, tenantConfig());
  },
};

export interface ThreatValidationResult {
  validation: { ran: boolean; outcome: string; reason?: string; target?: string | null; engine?: string };
  model: SaaSThreatModel;
}

export type ThreatStatus = 'candidate' | 'validated' | 'refuted' | 'false_positive';

export interface ModelFreshness {
  stale: boolean;
  generated_at: number;
  latest_asset_change: number | null;
  root_targets: string[];
  reason: string;
}
