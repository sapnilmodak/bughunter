import { apiClient } from './client';
import { getSelectedWorkspace } from '../workspace';

export interface MsfConn {
  host: string;
  port: number;
  username: string;
  password: string;
  ssl: boolean;
  timeout?: number;
}

export interface MsfStatus {
  available: boolean;
  version?: string;
  ruby?: string;
  api?: string;
  reason?: string;
}

export interface MsfRunResult {
  available: boolean;
  ran?: boolean;
  module?: string;
  target?: string;
  campaign_id?: string;
  engagement?: string | null;
  operator?: string;
  output?: string;
  session_count?: number;
  sessions_opened?: string[];
  error?: string;
  reason?: string;
}

export const metasploitApi = {
  async status(conn: MsfConn): Promise<MsfStatus> {
    return apiClient.post('/metasploit/status', conn);
  },
  async run(body: MsfConn & {
    module_type: string;
    module_name: string;
    options: Record<string, unknown>;
    target: string;
    campaign_id: string;
    read_timeout?: number;
  }): Promise<MsfRunResult> {
    // Live exploitation is campaign-gated server-side: always send the selected
    // workspace explicitly (the global interceptor only adds X-Workspace-Id when
    // plan enforcement is on, but Metasploit requires it unconditionally).
    const ws = getSelectedWorkspace();
    return apiClient.post('/metasploit/run', body, {
      headers: ws ? { 'X-Workspace-Id': ws } : {},
    });
  },
};
