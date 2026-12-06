import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export interface NetworkPort {
  ip: string;
  port: number;
  protocol: 'tcp' | 'udp';
  state: string;
  service_guess: string;
  banner: string;
}

export interface NetworkHost {
  ip: string;
  alive: boolean;
  discovered_via: string[];
  ttl: number | null;
  os_guess: string;
  os_guess_confidence: string;
  ports: NetworkPort[];
}

export interface NetworkDiscoveryResults {
  target: string;
  hosts_swept: number;
  truncated: boolean;
  hosts: NetworkHost[];
  counts: {
    hosts_swept?: number;
    hosts_alive?: number;
    open_ports?: number;
  };
  summary: string;
}

export interface NetworkDiscoveryScan {
  scan_id: string;
  target: string;
  status: 'running' | 'completed' | 'failed';
  results: NetworkDiscoveryResults;
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  created_by?: string;
  created_at: number;
  updated_at: number;
}

export interface NetworkDiscoveryProgress {
  scan_id: string;
  target: string;
  status: 'running' | 'completed' | 'failed';
  progress: { stage?: string; progress?: number; percentage?: number; error?: string };
  statistics: {
    hosts_swept?: number;
    hosts_alive?: number;
    open_ports?: number;
  };
  created_at: number;
  updated_at: number;
}

export interface NetworkDiscoveryListItem {
  scan_id: string;
  target: string;
  status: string;
  statistics: Record<string, number>;
  created_by?: string;
  created_at: number;
  updated_at: number;
}

export const networkDiscoveryApi = {
  /**
   * Start a network discovery scan against a CIDR/IP range already present
   * in authorized_targets as an IP/CIDR entry.
   */
  async start(target: string): Promise<{ scan_id: string; status: string; message: string }> {
    return apiClient.post('/network-discovery/start', { target });
  },

  async list(params?: { status?: string; limit?: number; offset?: number }): Promise<NetworkDiscoveryListItem[]> {
    return apiClient.get<NetworkDiscoveryListItem[]>('/network-discovery', { params }).then((res) => asArray<NetworkDiscoveryListItem>(res));
  },

  async get(scanId: string): Promise<NetworkDiscoveryScan> {
    return apiClient.get<NetworkDiscoveryScan>(`/network-discovery/${scanId}`);
  },

  async getProgress(scanId: string): Promise<NetworkDiscoveryProgress> {
    return apiClient.get<NetworkDiscoveryProgress>(`/network-discovery/${scanId}/progress`);
  },

  async delete(scanId: string): Promise<{ status: string; scan_id: string }> {
    return apiClient.delete(`/network-discovery/${scanId}`);
  },
};
