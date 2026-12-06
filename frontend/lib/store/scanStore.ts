import { create } from 'zustand';
import { Scan, ScanConfig, ScanScope } from '@/types';

export interface ScanFilters {
  status?: string[];
  search?: string;
  date_from?: string;
  date_to?: string;
}

interface ScanStore {
  scans: Scan[];
  selectedScan: Scan | null;
  filters: ScanFilters;
  pagination: {
    limit: number;
    offset: number;
    total: number;
  };

  // Actions
  setScans: (scans: Scan[]) => void;
  addScan: (scan: Scan) => void;
  updateScan: (id: string, updates: Partial<Scan>) => void;
  removeScan: (id: string) => void;
  selectScan: (scan: Scan | null) => void;
  setFilters: (filters: ScanFilters) => void;
  setPagination: (pagination: Partial<ScanStore['pagination']>) => void;
  reset: () => void;
}

const initialState = {
  scans: [],
  selectedScan: null,
  filters: {},
  pagination: {
    limit: 20,
    offset: 0,
    total: 0,
  },
};

export const useScanStore = create<ScanStore>((set) => ({
  ...initialState,

  setScans: (scans) => set({ scans }),

  addScan: (scan) =>
    set((state) => ({
      scans: [scan, ...state.scans],
    })),

  updateScan: (id, updates) =>
    set((state) => ({
      scans: state.scans.map((scan) => (scan.id === id ? { ...scan, ...updates } : scan)),
      selectedScan:
        state.selectedScan?.id === id ? { ...state.selectedScan, ...updates } : state.selectedScan,
    })),

  removeScan: (id) =>
    set((state) => ({
      scans: state.scans.filter((scan) => scan.id !== id),
      selectedScan: state.selectedScan?.id === id ? null : state.selectedScan,
    })),

  selectScan: (scan) => set({ selectedScan: scan }),

  setFilters: (filters) => set({ filters }),

  setPagination: (pagination) =>
    set((state) => ({
      pagination: { ...state.pagination, ...pagination },
    })),

  reset: () => set(initialState),
}));

