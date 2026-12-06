'use client';

import { useSyncExternalStore } from 'react';

/**
 * Which audit run every Platform Intelligence screen reads from. `undefined` means "the latest completed run" (the server default).
 * Kept outside React so the API client can attach it to every request without each screen having to thread a prop through.
 * Remembered per browser tab so a reload keeps the same view.
 */
const KEY = 'pa.run';
let current: string | undefined;
let loaded = false;
const listeners = new Set<() => void>();

function load(): void {
  if (loaded || typeof window === 'undefined') return;
  loaded = true;
  try {
    current = window.sessionStorage.getItem(KEY) || undefined;
  } catch {
    /* storage unavailable: the selection simply is not remembered */
  }
}

export function getSelectedRun(): string | undefined {
  load();
  return current;
}

export function setSelectedRun(id?: string): void {
  load();
  if (id === current) return;
  current = id || undefined;
  try {
    if (current) window.sessionStorage.setItem(KEY, current);
    else window.sessionStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
  listeners.forEach((l) => l());
}

function subscribe(l: () => void): () => void {
  listeners.add(l);
  return () => listeners.delete(l);
}

export function useSelectedRun(): string | undefined {
  return useSyncExternalStore(subscribe, getSelectedRun, () => undefined);
}
