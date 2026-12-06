import { apiClient } from './client';

export const toolsApi = {
  // Intruder
  /** Create a payload set. The server keeps sets in memory and addresses them by their index. */
  async createPayloadSet(data: {
    name: string;
    payloads: string[];
    encoding?: string | null;
  }): Promise<{ payload_set_id: number; name: string }> {
    return apiClient.post('/tools/intruder/payload-sets', data);
  },

  async startIntruderAttack(data: {
    /** Raw HTTP request with section-sign markers, e.g. GET https://host/?q=§q§ HTTP/1.1 */
    request_template: string;
    /** position = marker name between the section signs; payload_set_index = id from createPayloadSet */
    payload_positions: Array<{ position: string; payload_set_index: number }>;
    position_type?: 'sniper' | 'battering_ram' | 'pitchfork' | 'cluster_bomb';
    threads?: number;
    delay?: number;
    follow_redirects?: boolean;
    timeout?: number;
    grep_rules?: string[];
  }): Promise<any> {
    return apiClient.post('/tools/intruder/attack', data);
  },

  async getIntruderAttackStatus(attackId: string): Promise<any> {
    return apiClient.get(`/tools/intruder/attack/${attackId}`);
  },

  /** Returns the result rows (the endpoint wraps them as { attack_id, results, count }). */
  async getIntruderResults(attackId: string): Promise<any[]> {
    const res = await apiClient.get<any>(`/tools/intruder/attack/${attackId}/results`);
    return Array.isArray(res) ? res : Array.isArray(res?.results) ? res.results : [];
  },

  /** Diff every result against the baseline request number. Returns {} when the baseline is unknown. */
  async compareIntruderAttack(
    attackId: string,
    baseline: number
  ): Promise<{
    baseline?: number;
    comparisons?: Array<{ request_number: number; status_code_diff: boolean; length_diff: number; time_diff: number; grep_diff: boolean }>;
  }> {
    return apiClient.get(`/tools/intruder/attack/${attackId}/compare`, { params: { baseline } });
  },
  // Repeater
  async sendRepeaterRequest(data: {
    method: string;
    url: string;
    headers: any;
    body?: string;
  }): Promise<any> {
    return apiClient.post('/tools/repeater/send', data);
  },

  async saveRepeaterRequest(
    data: { method: string; url: string; headers?: Record<string, string>; body?: string },
    name?: string
  ): Promise<{ saved_id: string; message: string }> {
    return apiClient.post('/tools/repeater/save', data, { params: name ? { name } : undefined });
  },

  async getRepeaterHistory(): Promise<any> {
    return apiClient.get('/tools/repeater/history');
  },

  // Proxy
  async startProxy(): Promise<{
    running: boolean;
    listen_host: string;
    listen_port: number;
    captured_count: number;
    ca_cert_path: string | null;
  }> {
    return apiClient.post('/tools/proxy/start', {});
  },

  async stopProxy(): Promise<{ status: string }> {
    return apiClient.post('/tools/proxy/stop', {});
  },

  async getProxyStatus(): Promise<{
    running: boolean;
    listen_host: string;
    listen_port: number;
    captured_count: number;
    ca_cert_path: string | null;
  }> {
    return apiClient.get('/tools/proxy/status');
  },

  async getProxyCaptured(params?: { limit?: number; offset?: number }): Promise<{
    captured: Array<{
      id: string;
      method: string;
      url: string;
      request_headers: Record<string, string>;
      request_body: string | null;
      status_code: number;
      response_headers: Record<string, string>;
      response_body: string | null;
      timestamp: number;
    }>;
    count: number;
  }> {
    return apiClient.get('/tools/proxy/captured', { params });
  },

  async clearProxyCaptured(): Promise<{ status: string }> {
    return apiClient.delete('/tools/proxy/captured');
  },
};


