'use client';

import { useEffect } from 'react';
import { useUIStore } from '@/lib/store/uiStore';

/**
 * Every theme id, used as an <html> class. On each change we strip ALL of
 * these before adding the current one, so switching away from a custom
 * theme (e.g. genz) never leaves a stale class behind to override dark/light.
 * data-theme is the source of truth; the class is kept in sync for any
 * class-based CSS.
 */
const THEME_CLASSES = ['dark', 'light', 'genz', 'nextgen', 'formal'];

function applyResolved(resolved: string) {
  const root = document.documentElement;
  root.classList.remove(...THEME_CLASSES);
  root.classList.add(resolved);
  root.setAttribute('data-theme', resolved);
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const theme = useUIStore((state) => state.theme);

  useEffect(() => {
    if (theme === 'auto') {
      const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
      const run = () => applyResolved(mediaQuery.matches ? 'dark' : 'light');
      run();
      if (mediaQuery.addEventListener) {
        mediaQuery.addEventListener('change', run);
        return () => mediaQuery.removeEventListener('change', run);
      }
      // Fallback for older browsers
      mediaQuery.addListener(run);
      return () => mediaQuery.removeListener(run);
    }

    applyResolved(theme);
  }, [theme]);

  return <>{children}</>;
}
