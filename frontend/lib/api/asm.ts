import { apiClient } from './client';

export type ASMOverview = {
  total_assets: number;
  open_alerts: number;
  max_risk: number;
  average_risk: number;
  by_type: Record<string, number>;
  by_severity: Record<string, number>;
};

export type ASMAsset = {
  asset_id: string;
  asset_key: string;
  root_target: string;
  asset_type: string;
  value: string;
  status: string;
  severity: string;
  risk_score: number;
  evidence: Record<string, any>;
  metadata: Record<string, any>;
  source_scan_id?: string;
  first_seen: number;
  last_seen: number;
  updated_at: number;
};

export type ASMSnapshot = {
  snapshot_id: string;
  root_target: string;
  recon_scan_id?: string;
  summary: {
    total_assets?: number;
    by_type?: Record<string, number>;
    by_severity?: Record<string, number>;
    max_risk?: number;
  };
  diff: {
    new?: string[];
    removed?: string[];
    changed?: string[];
    new_count?: number;
    removed_count?: number;
    changed_count?: number;
  };
  created_by?: string;
  created_at: number;
};

export type ASMAlert = {
  alert_id: string;
  asset_id?: string;
  root_target: string;
  alert_type: string;
  severity: string;
  title: string;
  detail?: string;
  status: string;
  created_at: number;
  updated_at: number;
};

export type ASMAssetsResponse = {
  items: ASMAsset[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
};

export type ASMPassiveLookup = {
  domain: string;
  certificate_transparency: { hostnames?: string[]; entry_count?: number; error?: string | null };
  rdap: { registrar?: string | null; created?: string | null; updated?: string | null; expires?: string | null; nameservers?: string[]; statuses?: string[]; error?: string | null };
  asn_ranges: Array<{ query: string; asn: string | null; holder?: string | null; prefixes?: string[]; error?: string | null }>;
  dns_history: { error?: string | null; [k: string]: unknown } | null;
  hostnames: string[];
  errors: Array<{ source: string; query?: string; error: string }>;
};

export const asmApi = {
  startScan(target: string): Promise<{ recon_scan_id: string; status: string; target: string; message: string }> {
    return apiClient.post('/asm/scans/start', { target });
  },

  ingestRecon(reconScanId: string): Promise<ASMSnapshot> {
    return apiClient.post('/asm/ingest/recon', { recon_scan_id: reconScanId });
  },

  overview(rootTarget?: string): Promise<ASMOverview> {
    return apiClient.get('/asm/overview', { params: rootTarget ? { root_target: rootTarget } : undefined });
  },

  assets(params?: {
    root_target?: string;
    asset_type?: string;
    status?: string;
    severity?: string;
    q?: string;
    limit?: number;
    offset?: number;
  }): Promise<ASMAssetsResponse> {
    return apiClient.get('/asm/assets', { params });
  },

  snapshots(rootTarget?: string): Promise<{ items: ASMSnapshot[] }> {
    return apiClient.get('/asm/snapshots', { params: rootTarget ? { root_target: rootTarget } : undefined });
  },

  alerts(params?: { root_target?: string; status?: string; limit?: number }): Promise<{ items: ASMAlert[] }> {
    return apiClient.get('/asm/alerts', { params });
  },

  closeAlert(alertId: string): Promise<{ message: string }> {
    return apiClient.post(`/asm/alerts/${alertId}/close`, {});
  },

  /** Keyless passive enrichment (crt.sh CT + RDAP, optional ASN/DNS history). The domain must be an authorized target. */
  passiveLookup(body: { domain: string; ips?: string[]; include_dns_history?: boolean }): Promise<ASMPassiveLookup> {
    return apiClient.post('/asm/passive/lookup', body);
  },
};
