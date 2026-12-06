'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { extensionsApi } from '@/lib/api/extensions';
import { Plug, Plus, Settings2, Trash2, AlertTriangle, RefreshCw, SearchX } from 'lucide-react';
import { ExtensionConfigDrawer, InstallExtension } from '@/components/features/extensions/ExtensionDrawers';
import { ExtensionCatalog } from '@/components/features/extensions/ExtensionCatalog';
import { Banner, Btn, ConfirmDialog } from '@/components/admin/AdminKit';
import { errorText, isPlatformAdmin } from '@/lib/admin/areaLogic';
import { useAuthStore } from '@/lib/store/authStore';
import { useUIStore } from '@/lib/store/uiStore';
import { EmptyBlock, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Chip, RowMenu, SearchBox, Switch } from '../_ops/ops';

export default function ExtensionsPage() {
  const queryClient = useQueryClient();
  const [q, setQ] = useState('');
  const [view, setView] = useState<'all' | 'enabled' | 'disabled'>('all');

  const addToast = useUIStore((s) => s.addToast);
  const canInstall = isPlatformAdmin(useAuthStore((s) => s.user));
  const [installing, setInstalling] = useState(false);
  const [configFor, setConfigFor] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const failed = (e: unknown) => addToast(errorText(e), 'error');

  const { data: extensionsData, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['extensions'],
    queryFn: () => extensionsApi.list(),
  });

  const extensions = useMemo(() => extensionsData?.extensions || [], [extensionsData]);

  const enableMutation = useMutation({
    mutationFn: (extensionId: string) => extensionsApi.enable(extensionId),
    onError: failed,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['extensions'] });
    },
  });

  const disableMutation = useMutation({
    mutationFn: (extensionId: string) => extensionsApi.disable(extensionId),
    onError: failed,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['extensions'] });
    },
  });

  const uninstallMutation = useMutation({
    mutationFn: (extensionId: string) => extensionsApi.uninstall(extensionId),
    onError: failed,
    onSettled: () => setRemoving(null),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['extensions'] });
    },
  });

  const enabledCount = extensions.filter((e) => e.enabled).length;
  const busy = enableMutation.isPending || disableMutation.isPending;
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return extensions.filter(
      (e) =>
        (view === 'all' || (view === 'enabled' ? e.enabled : !e.enabled)) &&
        (!needle || `${e.name} ${e.description || ''}`.toLowerCase().includes(needle))
    );
  }, [extensions, q, view]);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Extensions']} title="Extensions" icon={Plug} subtitle="Manage installed extensions and plugins" actions={
        <Btn tone="primary" icon={Plus} onClick={() => setInstalling(true)} disabled={!canInstall}>Install extension</Btn>
      } />

      {!canInstall && <Banner tone="neutral">Installing, configuring, enabling, disabling and uninstalling extensions needs the system:admin permission.</Banner>}

      <div className="tz-strip" aria-label="Extension summary">
        <StripCell label="Installed" sub="Extensions on this instance">{isLoading ? '-' : extensions.length}</StripCell>
        <StripCell label="Enabled" sub="Currently running">{isLoading ? '-' : enabledCount}</StripCell>
        <StripCell label="Disabled" sub="Installed but off">{isLoading ? '-' : extensions.length - enabledCount}</StripCell>
      </div>

      <section className="tz-card" aria-label="Extensions">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search extensions..." label="Search extensions" />
          <span className="tz-group" role="group" aria-label="Status">
            <Chip active={view === 'all'} onClick={() => setView('all')} count={extensions.length}>All</Chip>
            <Chip active={view === 'enabled'} onClick={() => setView('enabled')} count={enabledCount}>Enabled</Chip>
            <Chip active={view === 'disabled'} onClick={() => setView('disabled')} count={extensions.length - enabledCount}>Disabled</Chip>
          </span>
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load extensions" text={errorText(error, 'The API did not respond. Check the connection and try again.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : isLoading ? (
          <div className="ops-gallery" aria-busy>
            {Array.from({ length: 6 }).map((_, i) => (
              <div key={i} className="ops-tile" data-static="true">
                <span className="tz-skel" style={{ width: '55%', height: 14 }} />
                <span className="tz-skel" style={{ width: '90%' }} />
                <span className="tz-skel" style={{ width: '65%' }} />
              </div>
            ))}
          </div>
        ) : rows.length === 0 ? (
          <EmptyBlock
            icon={q || view !== 'all' ? SearchX : Plug}
            title={extensions.length === 0 ? 'No extensions installed' : 'No extensions match'}
            text={extensions.length === 0 ? 'Installed extensions and plugins are listed here, where you can enable or remove them.' : 'Try a different search or status.'}
          />
        ) : (
          <div className="ops-gallery">
            {rows.map((extension) => (
              <div key={extension.extension_id} className="ops-tile" data-static="true">
                <span className="ops-tile-head">
                  <span className="ops-tile-ico" data-tone={extension.enabled ? 'accent' : 'muted'}>
                    <Plug />
                  </span>
                  <h3 title={extension.name} style={{ flex: 1 }}>{extension.name}</h3>
                  {canInstall && (
                    <RowMenu
                      label={`Actions for ${extension.name}`}
                      items={[
                        { label: 'Configuration', icon: Settings2, onClick: () => setConfigFor(extension.extension_id) },
                        { label: 'Uninstall', icon: Trash2, danger: true, onClick: () => setRemoving(extension.extension_id) },
                      ]}
                    />
                  )}
                </span>
                <p>{extension.description || 'No description'}</p>
                <span className="ops-tile-foot">
                  <span className="tz-group">
                    <Tag>v{String(extension.version).replace(/^v/i, '')}</Tag>
                    <Tag tone={extension.enabled ? 'green' : 'amber'}>{extension.enabled ? 'Enabled' : 'Disabled'}</Tag>
                  </span>
                  <Switch
                    label={extension.enabled ? `Disable ${extension.name}` : `Enable ${extension.name}`}
                    checked={extension.enabled}
                    disabled={busy || !canInstall}
                    onChange={(next) =>
                      next ? enableMutation.mutate(extension.extension_id) : disableMutation.mutate(extension.extension_id)
                    }
                  />
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <ExtensionCatalog canInstall={canInstall} />

      <InstallExtension open={installing} onClose={() => setInstalling(false)} />
      <ExtensionConfigDrawer extensionId={configFor} onClose={() => setConfigFor(null)} />
      <ConfirmDialog
        open={Boolean(removing)}
        title="Uninstall extension"
        confirmLabel="Uninstall"
        busy={uninstallMutation.isPending}
        onCancel={() => setRemoving(null)}
        onConfirm={() => removing && uninstallMutation.mutate(removing)}
      >
        Unload <b>{removing}</b>? Its hooks stop running.
      </ConfirmDialog>
    </div>
  );
}
