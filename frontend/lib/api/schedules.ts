import { apiClient } from './client';
import { asArray } from '@/lib/utils/asArray';

export type ScheduleType = 'web_scan' | 'network_discovery' | 'scanner_module';

export interface Schedule {
  schedule_id: string;
  name: string;
  cron_expression: string;
  scan_config: Record<string, any>;
  active: boolean;
  schedule_type: ScheduleType;
  created_at: number;
  updated_at: number;
  last_run?: number;
  next_run?: number;
}

export interface ScheduleCreate {
  name: string;
  cron_expression: string;
  scan_config: Record<string, any>;
  active?: boolean;
  schedule_type?: ScheduleType;
}

export interface ScheduleUpdate {
  name?: string;
  cron_expression?: string;
  scan_config?: Record<string, any>;
  active?: boolean;
}

export interface ScheduleLoopStatus {
  enabled: boolean;
  running: boolean;
  interval_seconds: number | null;
  last_tick: number | null;
  last_executed_count: number;
}

export const schedulesApi = {
  /**
   * List schedules
   */
  async list(activeOnly?: boolean): Promise<Schedule[]> {
    return apiClient.get<Schedule[]>('/schedules', { params: { active_only: activeOnly } }).then((res) => asArray<Schedule>(res));
  },

  /**
   * Get schedule by ID
   */
  async get(scheduleId: string): Promise<Schedule> {
    return apiClient.get<Schedule>(`/schedules/${scheduleId}`);
  },

  /**
   * Create schedule
   */
  async create(data: ScheduleCreate): Promise<Schedule> {
    return apiClient.post<Schedule>('/schedules', data);
  },

  /**
   * Update schedule
   */
  async update(scheduleId: string, data: ScheduleUpdate): Promise<Schedule> {
    return apiClient.put<Schedule>(`/schedules/${scheduleId}`, data);
  },

  /**
   * Delete schedule
   */
  async delete(scheduleId: string): Promise<void> {
    return apiClient.delete(`/schedules/${scheduleId}`);
  },

  async pause(scheduleId: string): Promise<{ message: string }> {
    return apiClient.post(`/schedules/${scheduleId}/pause`, {});
  },

  async resume(scheduleId: string): Promise<{ message: string }> {
    return apiClient.post(`/schedules/${scheduleId}/resume`, {});
  },

  /**
   * Trigger schedule manually
   */
  async trigger(scheduleId: string): Promise<{ message: string }> {
    return apiClient.post(`/schedules/${scheduleId}/trigger`, {});
  },

  /**
   * Status of the periodic loop driving execute_due_schedules()
   */
  async loopStatus(): Promise<ScheduleLoopStatus> {
    return apiClient.get<ScheduleLoopStatus>('/schedules/loop/status');
  },

  /**
   * Start/stop the periodic schedule-execution loop at runtime
   */
  async setLoopEnabled(enabled: boolean): Promise<ScheduleLoopStatus> {
    return apiClient.post<ScheduleLoopStatus>('/schedules/loop/enabled', { enabled });
  },
};

