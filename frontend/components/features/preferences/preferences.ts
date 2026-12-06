/** Mapping between the stored /ui/preferences record and the local UI store. Pure, unit tested. */
import type { UIPreferences, UIPreferencesResponse } from '@/lib/api/ui';

export type ThemeId = 'dark' | 'light' | 'auto' | 'genz' | 'nextgen' | 'formal';
export const THEME_IDS: ThemeId[] = ['dark', 'light', 'auto', 'genz', 'nextgen', 'formal'];
export const isThemeId = (value: unknown): value is ThemeId => THEME_IDS.includes(value as ThemeId);

/** Themes that paint on a light canvas, so hairlines and the "toggle theme" icon flip accordingly. */
export const LIGHT_THEME_IDS: ThemeId[] = ['light', 'formal'];
export const isLightTheme = (id: ThemeId): boolean => LIGHT_THEME_IDS.includes(id);

export interface LocalPrefs {
  theme: ThemeId;
  itemsPerPage: number;
  compactMode: boolean;
  sidebarCollapsed: boolean;
}

/** Everything the settings form edits except the theme, which is saved the moment it is picked. */
export type PrefsDraft = Omit<UIPreferences, 'theme'>;

export const DEFAULT_DRAFT: PrefsDraft = {
  language: 'en',
  timezone: 'UTC',
  date_format: 'YYYY-MM-DD',
  items_per_page: 20,
  compact_mode: false,
  sidebar_collapsed: false,
};

export const clampItems = (value: unknown, fallback = 20): number => {
  const n = Math.round(Number(value));
  return Number.isFinite(n) && n > 0 ? Math.min(100, Math.max(10, n)) : fallback;
};

/** Only the fields the server actually stored, and only if they are valid. */
export function storedToLocal(stored: Partial<UIPreferences> | null | undefined): Partial<LocalPrefs> {
  const out: Partial<LocalPrefs> = {};
  if (!stored) return out;
  if (isThemeId(stored.theme)) out.theme = stored.theme;
  if (typeof stored.items_per_page === 'number') out.itemsPerPage = clampItems(stored.items_per_page);
  if (typeof stored.compact_mode === 'boolean') out.compactMode = stored.compact_mode;
  if (typeof stored.sidebar_collapsed === 'boolean') out.sidebarCollapsed = stored.sidebar_collapsed;
  return out;
}

/** Initial form values: the stored record when one exists, otherwise this browser's current choices. */
export function draftFrom(response: UIPreferencesResponse | undefined, local: LocalPrefs): PrefsDraft {
  const stored: Partial<UIPreferences> = response && response.saved !== false ? response.preferences : {};
  return {
    language: stored.language || DEFAULT_DRAFT.language,
    timezone: stored.timezone || DEFAULT_DRAFT.timezone,
    date_format: stored.date_format || DEFAULT_DRAFT.date_format,
    items_per_page: clampItems(stored.items_per_page ?? local.itemsPerPage),
    compact_mode: stored.compact_mode ?? local.compactMode,
    sidebar_collapsed: stored.sidebar_collapsed ?? local.sidebarCollapsed,
  };
}

export const sameDraft = (a: PrefsDraft, b: PrefsDraft): boolean =>
  (Object.keys(DEFAULT_DRAFT) as Array<keyof PrefsDraft>).every((k) => a[k] === b[k]);

/**
 * The stored record is applied only when it is real and newer than what this browser last
 * applied, so a local change (such as the header theme toggle) is not undone on reload.
 */
export function shouldApply(response: UIPreferencesResponse, lastApplied: string | null): boolean {
  return response.saved === true && String(response.updated_at) !== lastApplied;
}
