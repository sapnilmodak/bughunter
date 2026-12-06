'use client';

import { ConsoleHeader, StepRibbon } from '@/components/console';
import { useState, useEffect } from 'react';
import { AppearanceSettings } from '@/components/features/preferences/AppearanceSettings';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { settingsApi } from '@/lib/api/settings';
import { Settings as SettingsIcon, Save, Key, Bell, Shield, Palette, Monitor, Undo2, Fingerprint } from 'lucide-react';
import { SecuritySettings } from '@/components/features/auth/SecuritySettings';
import {
  Banner, Btn, LoadingBlock, SettingGroup, SettingRow, Switch, ErrorBlock,
} from '@/components/admin/AdminKit';

type SectionKey = 'appearance' | 'system' | 'notifications' | 'security' | 'account';

const SECTIONS: { key: SectionKey; label: string; icon: typeof Palette; blurb: string }[] = [
  { key: 'appearance', label: 'UI Preferences', icon: Palette, blurb: 'Theme, density and regional preferences for your account.' },
  { key: 'system', label: 'System Settings', icon: Shield, blurb: 'Refresh behaviour and realtime updates.' },
  { key: 'notifications', label: 'Notifications', icon: Bell, blurb: 'Where alerts about critical findings are delivered.' },
  { key: 'security', label: 'Sign-in Security', icon: Fingerprint, blurb: 'Two-step sign-in and identity provisioning.' },
  { key: 'account', label: 'Account', icon: Key, blurb: 'Programmatic access and signed-in devices.' },
];

export default function SettingsPage() {
  const queryClient = useQueryClient();
  const [localSettings, setLocalSettings] = useState<Record<string, any>>({});
  const [section, setSection] = useState<SectionKey>('appearance');
  const [saved, setSaved] = useState(false);
  const [uiDirty, setUiDirty] = useState(false);

  const { data: settings, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['settings'],
    queryFn: () => settingsApi.get(),
  });

  useEffect(() => {
    if (settings) setLocalSettings(settings.settings || {});
  }, [settings]);

  const updateMutation = useMutation({
    mutationFn: (newSettings: Record<string, any>) => settingsApi.update(newSettings),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['settings'] });
      setSaved(true);
    },
  });

  const handleSave = () => updateMutation.mutate(localSettings);

  const serverSettings = settings?.settings || {};
  const dirtyKeys = Array.from(new Set([...Object.keys(serverSettings), ...Object.keys(localSettings)])).filter(
    (k) => k !== 'ui' && JSON.stringify(serverSettings[k]) !== JSON.stringify(localSettings[k]),
  );
  const dirty = dirtyKeys.length > 0;

  const sectionDirty: Record<SectionKey, boolean> = {
    appearance: uiDirty,
    system: dirtyKeys.includes('autoRefreshInterval') || dirtyKeys.includes('notificationsEnabled'),
    notifications: dirtyKeys.includes('emailNotifications') || dirtyKeys.includes('webhookNotifications'),
    security: false,
    account: false,
  };

  const discard = () => {
    setLocalSettings(serverSettings);
    setSaved(false);
  };
  const patch = (next: Record<string, any>) => {
    setSaved(false);
    setLocalSettings({ ...localSettings, ...next });
  };

  const current = SECTIONS.find((s) => s.key === section)!;

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Settings']} title="Settings" icon={SettingsIcon} subtitle="Manage preferences and system settings" />

      <div className="adm-settings">
          <nav className="adm-subnav" aria-label="Settings sections">
            {SECTIONS.map((s) => {
              const Icon = s.icon;
              return (
                <button key={s.key} type="button" className="adm-subnav-item" aria-current={section === s.key} onClick={() => setSection(s.key)}>
                  <Icon aria-hidden />
                  {s.label}
                  {sectionDirty[s.key] && <span className="adm-dirty" title="Unsaved changes" />}
                </button>
              );
            })}
          </nav>

          <div style={{ minWidth: 0 }} className="console-stack">
            {section !== 'appearance' && updateMutation.isError && <Banner tone="red">{(updateMutation.error as Error)?.message || 'Could not save settings'}</Banner>}
            {section !== 'appearance' && saved && !dirty && !updateMutation.isError && (
              <Banner tone="green" onDismiss={() => setSaved(false)}>Settings saved.</Banner>
            )}

            {/* Kept mounted so unsaved preference edits survive switching sections. */}
            <div className="console-stack" style={section !== 'appearance' ? { display: 'none' } : undefined}>
              <AppearanceSettings onDirtyChange={setUiDirty} />
            </div>

            {(section === 'system' || section === 'notifications') && isLoading && <LoadingBlock cells={0} rows={4} cols={2} />}
            {(section === 'system' || section === 'notifications') && isError && (
              <ErrorBlock title="Could not load settings" error={(error as { message?: string } | null)?.message} onRetry={() => refetch()} />
            )}
            {section === 'system' && settings && (
              <SettingGroup title="System Settings" description={current.blurb}>
                <SettingRow label="Auto-refresh Interval (seconds)" help="How often live views poll for updates. Between 5 and 300.">
                  <input
                    type="number"
                    aria-label="Auto-refresh Interval (seconds)"
                    value={localSettings.autoRefreshInterval || 30}
                    onChange={(e) => patch({ autoRefreshInterval: parseInt(e.target.value) || 30 })}
                    min={5}
                    max={300}
                  />
                </SettingRow>
                <SettingRow label="Enable Notifications" help="Receive real-time notifications">
                  <Switch label="Enable Notifications" checked={Boolean(localSettings.notificationsEnabled)} onChange={(v) => patch({ notificationsEnabled: v })} />
                </SettingRow>
              </SettingGroup>
            )}

            {section === 'notifications' && settings && (
              <SettingGroup title="Notifications" description={current.blurb}>
                <SettingRow label="Email Notifications" help="Receive email alerts for critical findings">
                  <Switch label="Email Notifications" checked={Boolean(localSettings.emailNotifications)} onChange={(v) => patch({ emailNotifications: v })} />
                </SettingRow>
                <SettingRow label="Webhook Notifications" help="Send notifications to webhooks">
                  <Switch label="Webhook Notifications" checked={Boolean(localSettings.webhookNotifications)} onChange={(v) => patch({ webhookNotifications: v })} />
                </SettingRow>
              </SettingGroup>
            )}

            {section === 'security' && <SecuritySettings />}

            {section === 'account' && (
              <>
                <SettingGroup title="Account" description={current.blurb}>
                  <SettingRow label="API Keys" help="Manage your API keys for programmatic access">
                    <Btn href="/api-keys" icon={Key}>Manage API Keys</Btn>
                  </SettingRow>
                  <SettingRow label="Active sessions" help="Review and revoke devices signed in to your account.">
                    <Btn href="/sessions" icon={Monitor}>View sessions</Btn>
                  </SettingRow>
                </SettingGroup>
              </>
            )}

            {section !== 'appearance' && dirty && (
              <div className="adm-savebar" role="region" aria-label="Unsaved changes">
                <p>You have unsaved changes.</p>
                <Btn icon={Undo2} onClick={discard} disabled={updateMutation.isPending}>Discard</Btn>
                <Btn tone="primary" icon={Save} onClick={handleSave} loading={updateMutation.isPending}>Save changes</Btn>
              </div>
            )}
          </div>
        </div>

      <StepRibbon title="Settings" steps={[{"label":"Choose","hint":"Profile, appearance and security"},{"label":"Save","hint":"Applies to your account"},{"label":"Review","hint":"Sessions and API keys live under Platform"}]} />
    </div>
  );
}
