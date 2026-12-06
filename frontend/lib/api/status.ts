import { apiClient } from './client';

export interface SystemStatus {
  status: string;
  version: string;
  active_scans: number;
  total_scans: number;
  uptime: number;
}

export interface HealthResponse {
  status: string;
  version: string;
  timestamp: number;
}

export interface SystemStats {
  total_scans: number;
  completed_scans: number;
  failed_scans: number;
  active_scans: number;
  total_findings: number;
  findings_by_severity: Record<string, number>;
  findings_by_type: Record<string, number>;
  success_rate: number;
}

export interface OOBListenerChannelStatus {
  enabled: boolean;
  host: string;
  port: number;
  running: boolean;
  suffix?: string;
}

export interface OOBListenerStatus {
  http_listener: OOBListenerChannelStatus;
  dns_listener: OOBListenerChannelStatus;
  smtp_listener: OOBListenerChannelStatus;
  ldap_listener: OOBListenerChannelStatus;
}

export const statusApi = {
  /**
   * Get system status
   */
  async getStatus(): Promise<SystemStatus> {
    return apiClient.get<SystemStatus>('/status');
  },

  /**
   * Health check
   */
  async health(): Promise<HealthResponse> {
    return apiClient.get<HealthResponse>('/health');
  },

  /**
   * Get system statistics
   */
  async getStats(): Promise<SystemStats> {
    return apiClient.get<SystemStats>('/stats');
  },

  /**
   * Live OOB HTTP/DNS/SMTP/LDAP listener status
   * (GET /api/v1/attack-intelligence/oob/status)
   */
  async getOobStatus(): Promise<OOBListenerStatus> {
    return apiClient.get<OOBListenerStatus>('/attack-intelligence/oob/status');
  },
};

