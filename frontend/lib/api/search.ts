import { apiClient } from './client';

export interface FilterMetadata {
  filters: { name: string; type: 'select' | 'text' | 'date' | string; options?: string[] }[];
  sort_fields: string[];
  default_sort: string;
}

export const searchApi = {
  async advancedSearch(query: {
    query?: string;
    filters: any;
    entity_types: string[];
    sort_by: string;
    sort_order: string;
    limit: number;
    offset: number;
  }): Promise<any> {
    return apiClient.post('/search/advanced', query);
  },

  async getSuggestions(q: string, entityType?: string): Promise<any> {
    return apiClient.get('/search/suggestions', { params: { q, entity_type: entityType } });
  },

  async getSavedSearches(): Promise<any> {
    return apiClient.get('/search/saved-searches');
  },

  async saveSearch(data: {
    name: string;
    query?: string;
    filters: any;
    entity_types: string[];
  }): Promise<any> {
    return apiClient.post('/search/saved-searches', data);
  },

  async deleteSavedSearch(searchId: string): Promise<void> {
    return apiClient.delete(`/search/saved-searches/${encodeURIComponent(searchId)}`);
  },

  async getFilterMetadata(entityType: string): Promise<FilterMetadata> {
    const response = await apiClient.get<{ metadata?: FilterMetadata }>('/search/filters/metadata', {
      params: { entity_type: entityType },
    });
    if (!Array.isArray(response?.metadata?.filters)) throw new Error('Unexpected filter metadata response');
    return response.metadata!;
  },
};

