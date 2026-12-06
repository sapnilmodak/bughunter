'use client';

/**
 * Applies the signed-in user's stored UI preferences to this browser. Mounted inside the
 * authenticated shell only, so it never calls the API from the login page.
 */
import './density.css';
import { useEffect } from 'react';
import { useQuery } from '@tanstack/react-query';
import { uiApi } from '@/lib/api/ui';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import { shouldApply, storedToLocal } from './preferences';

export const preferencesKey = (userId?: string) => ['ui-preferences', userId || 'anonymous'];
const appliedKey = (userId: string) => `ui-prefs-applied:${userId}`;

export function markApplied(userId: string | undefined, updatedAt: number) {
  if (!userId) return;
  try {
    window.localStorage.setItem(appliedKey(userId), String(updatedAt));
  } catch {
    /* private mode: the record is simply re-applied next time */
  }
}

function readApplied(userId: string): string | null {
  try {
    return window.localStorage.getItem(appliedKey(userId));
  } catch {
    return null;
  }
}

export function PreferenceSync() {
  const userId = useAuthStore((s) => s.user?.user_id);
  const compactMode = useUIStore((s) => s.compactMode);

  // A failure is silent here (the local choices stay in force); Settings shows the server's message.
  const { data } = useQuery({
    queryKey: preferencesKey(userId),
    queryFn: () => uiApi.getPreferences(),
    enabled: Boolean(userId),
    retry: false,
  });

  useEffect(() => {
    if (!data || !userId || data.user_id !== userId || !shouldApply(data, readApplied(userId))) return;
    useUIStore.setState(storedToLocal(data.preferences));
    markApplied(userId, data.updated_at);
  }, [data, userId]);

  useEffect(() => {
    const root = document.documentElement;
    if (compactMode) root.setAttribute('data-density', 'compact');
    else root.removeAttribute('data-density');
  }, [compactMode]);

  return null;
}
