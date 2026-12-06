import { create } from 'zustand';
import { CveTemplate } from '@/types';

export interface CveTemplateFilters {
  q?: string;
  severity?: string;
  source?: string;
  tier?: string;
  status?: string;
}

interface CveTemplatesStore {
  items: CveTemplate[];
  filters: CveTemplateFilters;
  pagination: {
    limit: number;
    offset: number;
    total: number;
  };

  setItems: (items: CveTemplate[]) => void;
  setFilters: (filters: CveTemplateFilters) => void;
  setPagination: (pagination: Partial<CveTemplatesStore['pagination']>) => void;
  reset: () => void;
}

const initialState = {
  items: [],
  filters: {},
  pagination: {
    limit: 50,
    offset: 0,
    total: 0,
  },
};

export const useCveTemplatesStore = create<CveTemplatesStore>((set) => ({
  ...initialState,

  setItems: (items) => set({ items }),

  setFilters: (filters) => set({ filters }),

  setPagination: (pagination) =>
    set((state) => ({
      pagination: { ...state.pagination, ...pagination },
    })),

  reset: () => set(initialState),
}));
