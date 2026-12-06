/**
 * The API has no "list diffs" route, so the history is a per-browser list of
 * diff IDs this user computed or opened. Results themselves stay on the server.
 */
import type { ScanDiffResult } from '@/lib/api/scan-diff';

export interface DiffHistoryEntry {
  diff_id: string;
  scan_type: string;
  baseline_scan_id: string;
  current_scan_id: string;
  newly: number;
  fixed: number;
  seen_at: number;
}

export const HISTORY_LIMIT = 20;
const KEY = 'scan-diff-history';

export function toEntry(result: ScanDiffResult, now: number): DiffHistoryEntry | null {
  if (!result.diff_id) return null;
  return {
    diff_id: result.diff_id,
    scan_type: String(result.scan_type),
    baseline_scan_id: String(result.baseline_scan_id),
    current_scan_id: String(result.current_scan_id),
    newly: result.newly_introduced?.length ?? 0,
    fixed: result.fixed?.length ?? 0,
    seen_at: now,
  };
}

export function addEntry(list: DiffHistoryEntry[], entry: DiffHistoryEntry): DiffHistoryEntry[] {
  return [entry, ...list.filter((e) => e.diff_id !== entry.diff_id)].slice(0, HISTORY_LIMIT);
}

export function parseHistory(raw: string | null): DiffHistoryEntry[] {
  try {
    const value: unknown = JSON.parse(raw || '[]');
    if (!Array.isArray(value)) return [];
    return value.filter(
      (e): e is DiffHistoryEntry => Boolean(e) && typeof e.diff_id === 'string' && typeof e.scan_type === 'string'
    );
  } catch {
    return [];
  }
}

export function loadHistory(): DiffHistoryEntry[] {
  try {
    return parseHistory(window.localStorage.getItem(KEY));
  } catch {
    return [];
  }
}

export function storeHistory(list: DiffHistoryEntry[]): void {
  try {
    window.localStorage.setItem(KEY, JSON.stringify(list));
  } catch {
    // Storage unavailable (private window): history simply does not persist.
  }
}
