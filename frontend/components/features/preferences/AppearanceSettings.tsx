'use client';

/** Per-account UI preferences, stored through /ui/preferences, /ui/themes and /ui/theme. */
import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RotateCcw, Save, Undo2 } from 'lucide-react';
import { Banner, Btn, ConfirmDialog, ErrorBlock, LoadingBlock, SettingGroup, SettingRow, Switch } from '@/components/admin/AdminKit';
import { can, errorText } from '@/components/features/analytics/logic';
import { uiApi } from '@/lib/api/ui';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import { markApplied, preferencesKey } from './PreferenceSync';
import { DEFAULT_DRAFT, THEME_IDS, clampItems, draftFrom, isThemeId, sameDraft, storedToLocal, type PrefsDraft, type ThemeId } from './preferences';

const FALLBACK_THEMES = THEME_IDS.map((id) => ({ id, name: id, description: '', colors: {} }));

export function AppearanceSettings({ onDirtyChange }: { onDirtyChange?: (dirty: boolean) => void }) {
  const user = useAuthStore((s) => s.user);
  const theme = useUIStore((s) => s.theme);
  const setTheme = useUIStore((s) => s.setTheme);
  const addToast = useUIStore((s) => s.addToast);
  const queryClient = useQueryClient();
  const key = preferencesKey(user?.user_id);

  const prefs = useQuery({ queryKey: key, queryFn: () => uiApi.getPreferences(), enabled: Boolean(user), retry: false });
  const themes = useQuery({ queryKey: ['ui-themes'], queryFn: () => uiApi.getThemes(), retry: false });
  // Without a readable record (for example a role without scans:read) choices stay local to this browser.
  const allowed = can(user, 'scans:update') && !prefs.isError;

  const [draft, setDraft] = useState<PrefsDraft | null>(null);
  const [baseline, setBaseline] = useState<PrefsDraft | null>(null);
  const [resetPending, setResetPending] = useState(false);
  const [confirmReset, setConfirmReset] = useState(false);

  useEffect(() => {
    if ((!prefs.data && !prefs.isError) || baseline) return;
    const initial = draftFrom(prefs.data, useUIStore.getState());
    setBaseline(initial);
    setDraft(initial);
  }, [prefs.data, prefs.isError, baseline]);

  const dirty = resetPending || Boolean(draft && baseline && !sameDraft(draft, baseline));
  useEffect(() => onDirtyChange?.(dirty), [dirty, onDirtyChange]);

  /** Re-read the stored record so the sync component treats it as already applied here. */
  const refreshStored = async () => {
    const fresh = await uiApi.getPreferences();
    markApplied(user?.user_id, fresh.updated_at);
    queryClient.setQueryData(key, fresh);
  };

  const saveTheme = useMutation({
    mutationFn: async (next: ThemeId) => {
      await uiApi.setTheme(next);
      await refreshStored();
    },
  });

  const save = useMutation({
    mutationFn: async (next: PrefsDraft) => {
      const record = { ...next, theme: useUIStore.getState().theme };
      await uiApi.savePreferences(record);
      useUIStore.setState(storedToLocal(record));
      await refreshStored();
    },
    onSuccess: (_d, next) => {
      setBaseline(next);
      setResetPending(false);
      addToast('Preferences saved', 'success');
    },
  });

  const preview = (value: PrefsDraft) =>
    useUIStore.setState({
      itemsPerPage: clampItems(value.items_per_page),
      compactMode: value.compact_mode,
      sidebarCollapsed: value.sidebar_collapsed,
    });

  const change = (patch: Partial<PrefsDraft>) => {
    if (!draft) return;
    const next = { ...draft, ...patch };
    setDraft(next);
    save.reset();
    // Items per page is clamped only on save so that typing is not fought.
    if ('compact_mode' in patch || 'sidebar_collapsed' in patch) preview(next);
  };

  const pickTheme = (next: ThemeId) => {
    setTheme(next);
    saveTheme.reset();
    if (allowed) saveTheme.mutate(next);
  };

  const discard = () => {
    if (!baseline) return;
    setDraft(baseline);
    preview(baseline);
    const stored = prefs.data?.preferences.theme;
    if (resetPending && isThemeId(stored)) setTheme(stored);
    setResetPending(false);
    save.reset();
  };

  if (!draft) return <LoadingBlock cells={0} rows={5} cols={2} />;

  const list = themes.data?.themes?.length ? themes.data.themes : FALLBACK_THEMES;

  return (
    <>
      {prefs.isError && (
        <ErrorBlock
          title="Could not load your saved preferences"
          error={errorText(prefs.error)}
          onRetry={async () => {
            const result = await prefs.refetch();
            if (result.data) setBaseline(null);
          }}
        />
      )}
      {!allowed && !prefs.isError && <Banner tone="amber">Saving preferences to your account needs the scans:update permission. Changes here apply to this browser only.</Banner>}
      {prefs.isError && <Banner tone="amber">Changes here apply to this browser only.</Banner>}
      {themes.isError && <Banner tone="amber">The theme list could not be loaded ({errorText(themes.error)}). The built-in themes are shown.</Banner>}
      {saveTheme.isError && <Banner tone="red">Theme applied in this browser, but not saved to your account: {errorText(saveTheme.error)}</Banner>}
      {save.isError && <Banner tone="red">Preferences not saved: {errorText(save.error)}</Banner>}

      <SettingGroup title="Appearance" description="Theme and density for your account.">
        <SettingRow label="Theme" help={allowed ? 'Applied and saved as soon as you pick it. Auto follows your operating system.' : 'Applied in this browser. Auto follows your operating system.'}>
          <div className="adm-themes" role="group" aria-label="Theme">
            {list.map((t) => (
              <button
                key={t.id}
                type="button"
                className="adm-theme"
                aria-pressed={theme === t.id}
                disabled={!isThemeId(t.id) || saveTheme.isPending}
                title={isThemeId(t.id) ? t.description : 'This console cannot render this theme'}
                onClick={() => isThemeId(t.id) && pickTheme(t.id)}
              >
                <i data-t={t.id} />
                {t.name}
              </button>
            ))}
          </div>
        </SettingRow>
        <SettingRow label="Compact Mode" help="Tighter panels, tables and spacing. Previewed immediately.">
          <Switch label="Compact Mode" checked={draft.compact_mode} onChange={(v) => change({ compact_mode: v })} />
        </SettingRow>
        <SettingRow label="Collapsed sidebar" help="Start with the navigation sidebar collapsed. Previewed immediately.">
          <Switch label="Collapsed sidebar" checked={draft.sidebar_collapsed} onChange={(v) => change({ sidebar_collapsed: v })} />
        </SettingRow>
      </SettingGroup>

      <SettingGroup title="Regional and list preferences" description="Stored with your account. Pages do not apply these four values yet.">
        <SettingRow label="Items Per Page" help="Preferred page size, between 10 and 100.">
          <input type="number" aria-label="Items Per Page" min={10} max={100} step={10} value={draft.items_per_page || ''} onChange={(e) => change({ items_per_page: Number(e.target.value) })} />
        </SettingRow>
        <SettingRow label="Language" help="Language code, for example en.">
          <input type="text" aria-label="Language" maxLength={10} value={draft.language} onChange={(e) => change({ language: e.target.value })} />
        </SettingRow>
        <SettingRow label="Timezone" help="For example UTC or Asia/Kolkata.">
          <input type="text" aria-label="Timezone" maxLength={64} value={draft.timezone} onChange={(e) => change({ timezone: e.target.value })} />
        </SettingRow>
        <SettingRow label="Date format">
          <select aria-label="Date format" value={draft.date_format} onChange={(e) => change({ date_format: e.target.value })}>
            {Array.from(new Set(['YYYY-MM-DD', 'DD/MM/YYYY', 'MM/DD/YYYY', draft.date_format])).map((f) => <option key={f} value={f}>{f}</option>)}
          </select>
        </SettingRow>
        <SettingRow label="Reset UI preferences" help="Restore the defaults. Nothing is saved until you save.">
          <Btn tone="danger" icon={RotateCcw} onClick={() => setConfirmReset(true)}>Reset to defaults</Btn>
        </SettingRow>
      </SettingGroup>

      {(dirty || prefs.data?.saved === false) && (
        <div className="adm-savebar" role="region" aria-label="Preference changes">
          <p>{dirty ? 'You have unsaved preference changes.' : 'These preferences are not saved to your account yet.'}</p>
          <Btn icon={Undo2} onClick={discard} disabled={!dirty || save.isPending}>Discard</Btn>
          <Btn
            tone="primary"
            icon={Save}
            disabled={!allowed}
            loading={save.isPending}
            onClick={() => {
              const next = { ...draft, items_per_page: clampItems(draft.items_per_page), language: draft.language.trim() || 'en', timezone: draft.timezone.trim() || 'UTC' };
              setDraft(next);
              save.mutate(next);
            }}
          >
            Save preferences
          </Btn>
        </div>
      )}

      <ConfirmDialog
        open={confirmReset}
        title="Reset UI preferences"
        confirmLabel="Reset"
        onCancel={() => setConfirmReset(false)}
        onConfirm={() => {
          setDraft(DEFAULT_DRAFT);
          preview(DEFAULT_DRAFT);
          setTheme('dark');
          setResetPending(true);
          setConfirmReset(false);
        }}
      >
        Reset theme, density, sidebar, page size and regional values to their defaults? You can still discard this before saving.
      </ConfirmDialog>
    </>
  );
}
