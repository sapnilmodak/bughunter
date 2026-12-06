import { apiClient } from './client';

export const dashboardApi = {
  async getWidgets(): Promise<any> {
    return apiClient.get('/dashboard/widgets');
  },

  async createWidget(data: any): Promise<any> {
    return apiClient.post('/dashboard/widgets', data);
  },

  async updateWidget(widgetId: string, data: any): Promise<any> {
    return apiClient.put(`/dashboard/widgets/${widgetId}`, data);
  },

  async deleteWidget(widgetId: string): Promise<void> {
    return apiClient.delete(`/dashboard/widgets/${widgetId}`);
  },

  async getLayout(): Promise<any> {
    return apiClient.get('/dashboard/layout');
  },

  async saveLayout(layout: any): Promise<any> {
    // The route stores the raw request body, so the layout object is sent unwrapped.
    return apiClient.put('/dashboard/layout', layout);
  },

  async getQuickStats(): Promise<any> {
    return apiClient.get('/dashboard/quick-stats');
  },

  async getRecentActivity(limit: number = 20): Promise<any> {
    return apiClient.get('/dashboard/recent-activity', { params: { limit } });
  },
};

