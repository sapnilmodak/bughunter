import { apiClient } from './client';

export interface AttackGraphNode {
  id: string;
  finding_index: number;
  label: string;
  severity: string;
  source_scan_type: string | null;
}

export interface AttackGraphEdge {
  from: string;
  to: string;
  kind: string;
}

export interface AttackGraphChain {
  id: string;
  label: string;
  severity: string;
  description: string;
  cross_domain: boolean;
  source_types_involved?: string[];
}

export interface AttackGraphSource {
  source_scan_type: string;
  scan_id?: string;
  run_id?: string;
  finding_count: number;
}

export interface CrossModuleAttackGraph {
  version: number;
  scan_id: string;
  target: string;
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
  suggested_chains: AttackGraphChain[];
  source_types_present: string[];
  sources: AttackGraphSource[];
}

export const attackGraphApi = {
  /**
   * Correlates the most recent completed network_discovery / network-device-posture /
   * credentialed-infrastructure / active-directory-ldap results for `target` (exact
   * label match across those scans) into a single cross-module attack graph.
   */
  async getCrossModule(target: string): Promise<CrossModuleAttackGraph> {
    return apiClient.get<CrossModuleAttackGraph>('/attack-graph/cross-module', { params: { target } });
  },
};
