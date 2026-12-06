'use client';

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ReactNode, useState } from 'react';
import { ToastContainer } from '@/components/ui/Toast';
import { useUIStore } from '@/lib/store/uiStore';
import { ThemeProvider } from '@/components/providers/ThemeProvider';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      refetchOnWindowFocus: false,
      retry: 1,
      staleTime: 5 * 60 * 1000, // 5 minutes
    },
  },
});

export function Providers({ children }: { children: ReactNode }) {
  const toastQueue = useUIStore((state) => state.toastQueue);
  const removeToast = useUIStore((state) => state.removeToast);

  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        {children}
        <ToastContainer toasts={toastQueue} onClose={removeToast} />
      </ThemeProvider>
    </QueryClientProvider>
  );
}

