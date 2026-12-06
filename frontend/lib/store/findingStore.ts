import { create } from 'zustand';
import { Finding, FindingFilters, FindingStatus } from '@/types';

interface FindingStore {
  findings: Finding[];
  selectedFinding: Finding | null;
  filters: FindingFilters;
  bulkSelection: string[];
  pagination: {
    limit: number;
    offset: number;
    total: number;
  };

  // Actions
  setFindings: (findings: Finding[]) => void;
  addFinding: (finding: Finding) => void;
  updateFinding: (scanId: string, findingIndex: number, updates: Partial<Finding>) => void;
  removeFinding: (scanId: string, findingIndex: number) => void;
  selectFinding: (finding: Finding | null) => void;
  setFilters: (filters: FindingFilters) => void;
  toggleBulkSelection: (id: string) => void;
  clearBulkSelection: () => void;
  setPagination: (pagination: Partial<FindingStore['pagination']>) => void;
  reset: () => void;
}

const initialState = {
  findings: [],
  selectedFinding: null,
  filters: {},
  bulkSelection: [],
  pagination: {
    limit: 50,
    offset: 0,
    total: 0,
  },
};

export const useFindingStore = create<FindingStore>((set) => ({
  ...initialState,

  setFindings: (findings) => set({ findings }),

  addFinding: (finding) =>
    set((state) => ({
      findings: [finding, ...state.findings],
    })),

  updateFinding: (scanId, findingIndex, updates) =>
    set((state) => ({
      findings: state.findings.map((f) =>
        f.scan_id === scanId && f.finding_index === findingIndex ? { ...f, ...updates } : f
      ),
      selectedFinding:
        state.selectedFinding?.scan_id === scanId &&
        state.selectedFinding?.finding_index === findingIndex
          ? { ...state.selectedFinding, ...updates }
          : state.selectedFinding,
    })),

  removeFinding: (scanId, findingIndex) =>
    set((state) => ({
      findings: state.findings.filter(
        (f) => !(f.scan_id === scanId && f.finding_index === findingIndex)
      ),
      selectedFinding:
        state.selectedFinding?.scan_id === scanId &&
        state.selectedFinding?.finding_index === findingIndex
          ? null
          : state.selectedFinding,
    })),

  selectFinding: (finding) => set({ selectedFinding: finding }),

  setFilters: (filters) => set({ filters }),

  toggleBulkSelection: (id) =>
    set((state) => ({
      bulkSelection: state.bulkSelection.includes(id)
        ? state.bulkSelection.filter((i) => i !== id)
        : [...state.bulkSelection, id],
    })),

  clearBulkSelection: () => set({ bulkSelection: [] }),

  setPagination: (pagination) =>
    set((state) => ({
      pagination: { ...state.pagination, ...pagination },
    })),

  reset: () => set(initialState),
}));

