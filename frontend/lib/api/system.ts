import { apiClient } from './client';

export interface AutonomousStatus {
  enabled: boolean;
  message: string;
}

export interface ToolkitToolStatus {
  name: string;
  label: string;
  category: string;
  installed: boolean;
  path?: string | null;
}

export interface BinaryToolkitStatus {
  status: string;
  mode: string;
  validated: boolean;
  installed_count: number;
  total_count: number;
  missing_count: number;
  manifest_path: string;
  checked_at: number;
  tools: ToolkitToolStatus[];
}

export interface SystemResources {
  state: 'healthy' | 'warning' | 'critical' | 'exhausted';
  sampled_at: number;
  memory: { total_mb: number; available_mb: number; used_mb: number; percent: number };
  cpu: { percent: number };
  process: { memory_mb: number; memory_percent: number; cpu_percent: number };
  thresholds: {
    memory_warning_percent: number;
    memory_critical_percent: number;
    cpu_warning_percent: number;
    cpu_critical_percent: number;
  };
}

export const systemApi = {
  async getResources(): Promise<SystemResources> {
    return apiClient.get<SystemResources>('/system/resources');
  },

  /**
   * Get autonomous mode status
   */
  async getAutonomousStatus(): Promise<AutonomousStatus> {
    return apiClient.get<AutonomousStatus>('/system/autonomous/status');
  },

  /**
   * Toggle autonomous mode
   */
  async toggleAutonomous(enabled: boolean): Promise<AutonomousStatus> {
    return apiClient.post<AutonomousStatus>('/system/autonomous/toggle', { enabled });
  },

  async getBinaryToolkitStatus(): Promise<BinaryToolkitStatus> {
    return apiClient.get<BinaryToolkitStatus>('/system/binary-toolkit');
  },
};

