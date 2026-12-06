import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { ThemeId } from '@/components/features/preferences/preferences';

interface UIStore {
  theme: ThemeId;
  sidebarCollapsed: boolean;
  /** Mobile drawer nav (< lg); not persisted */
  mobileNavOpen: boolean;
  itemsPerPage: number;
  compactMode: boolean;
  toastQueue: Array<{ id: string; message: string; variant: 'success' | 'error' | 'warning' | 'info' }>;

  // Actions
  setTheme: (theme: ThemeId) => void;
  toggleSidebar: () => void;
  setMobileNavOpen: (open: boolean) => void;
  openMobileNav: () => void;
  closeMobileNav: () => void;
  setItemsPerPage: (count: number) => void;
  setCompactMode: (enabled: boolean) => void;
  addToast: (message: string, variant?: 'success' | 'error' | 'warning' | 'info') => void;
  removeToast: (id: string) => void;
}

export const useUIStore = create<UIStore>()(
  persist(
    (set) => ({
      theme: 'dark',
      sidebarCollapsed: false,
      mobileNavOpen: false,
      itemsPerPage: 20,
      compactMode: false,
      toastQueue: [],

      setTheme: (theme) => set({ theme }),

      toggleSidebar: () =>
        set((state) => ({
          sidebarCollapsed: !state.sidebarCollapsed,
        })),

      setMobileNavOpen: (open) => set({ mobileNavOpen: open }),
      openMobileNav: () => set({ mobileNavOpen: true }),
      closeMobileNav: () => set({ mobileNavOpen: false }),

      setItemsPerPage: (count) => set({ itemsPerPage: count }),

      setCompactMode: (enabled) => set({ compactMode: enabled }),

      addToast: (message, variant = 'info') => {
        const id = Math.random().toString(36).substring(7);
        set((state) => ({
          toastQueue: [...state.toastQueue, { id, message, variant }],
        }));
        return id;
      },

      removeToast: (id) =>
        set((state) => ({
          toastQueue: state.toastQueue.filter((t) => t.id !== id),
        })),
    }),
    {
      name: 'ui-storage',
      partialize: (state) => ({
        theme: state.theme,
        sidebarCollapsed: state.sidebarCollapsed,
        itemsPerPage: state.itemsPerPage,
        compactMode: state.compactMode,
      }),
    }
  )
);

