import { apiClient } from './client';
import type { AnalyticsPeriod } from './analytics';

export interface TimelinePoint {
  date: string;
  timestamp: number;
  vulnerabilities: number;
  critical?: number;
  high: number;
  medium: number;
  low: number;
  info?: number;
}
export interface PieSlice { label: string; value: number; color: string }
export interface HeatCell { x: string; y: string; value: number }
export interface SankeyLink { source: string; target: string; value: number }
export interface GraphNode { id: string | null; label: string | null; group: string }
export interface GraphEdge { from: string | null; to: string | null; value: number }
export type TrendMetric = 'vulnerabilities' | 'scans' | 'findings';

export const chartsApi = {
  async getVulnerabilityTimeline(period: AnalyticsPeriod): Promise<{ period: string; data: TimelinePoint[]; count: number }> {
    return apiClient.get('/charts/vulnerability-timeline', { params: { period } });
  },

  async getSeverityPie(scanId?: string): Promise<{ scan_id: string | null; data: PieSlice[]; total: number }> {
    return apiClient.get('/charts/severity-pie', { params: { scan_id: scanId } });
  },

  async getTrendLine(metric: TrendMetric, period: AnalyticsPeriod): Promise<{ metric: string; data: Array<{ date: string; value: number }>; count: number }> {
    return apiClient.get('/charts/trend-line', { params: { metric, period } });
  },

  async getHeatmap(dimensionX: string, dimensionY: string): Promise<{ data: HeatCell[]; count: number }> {
    return apiClient.get('/charts/heatmap', { params: { dimension_x: dimensionX, dimension_y: dimensionY } });
  },

  async getSankey(sourceField: string, targetField: string): Promise<{ links: SankeyLink[]; node_count: number; link_count: number }> {
    return apiClient.get('/charts/sankey', { params: { source_field: sourceField, target_field: targetField } });
  },

  async getNetworkGraph(entityType: 'findings' | 'scans'): Promise<{ entity_type: string; nodes: GraphNode[]; edges: GraphEdge[] }> {
    return apiClient.get('/charts/network-graph', { params: { entity_type: entityType } });
  },

  /** The backend serves only the fixed "line" and "bar" series and rejects custom queries. */
  async getCustomChart(type: 'line' | 'bar'): Promise<{ type: string; data: Array<{ x?: number; y?: number; label?: string; value?: number }> }> {
    return apiClient.post('/charts/custom', { type });
  },
};
