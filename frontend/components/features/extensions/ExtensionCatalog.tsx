'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { extensionCatalogApi, type CatalogEntry, type DependencyResolution } from '@/lib/api/extensionCatalog';
import { extensionsApi } from '@/lib/api/extensions';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/admin/areaLogic';
import { Banner, Btn, ConfirmDialog, CopyIconButton, Drawer, ErrorBlock, LoadingBlock, Panel, Tag } from '@/components/admin/AdminKit';

function statusTag(entry: CatalogEntry) {
  if (entry.errors.length) return <Tag tone="red" title={entry.errors.join('; ')}>Invalid</Tag>;
  if (entry.allowlist === 'not_listed') return <Tag tone="red">Not on allowlist</Tag>;
  if (entry.loaded_version === entry.version) return <Tag tone="green">Loaded</Tag>;
  if (entry.loaded_version) return <Tag tone="amber">Loaded: v{entry.loaded_version}</Tag>;
  return <Tag tone="accent">Available</Tag>;
}

function Problems({ resolution }: { resolution: DependencyResolution }) {
  return (
    <>
      {resolution.missing.map((m) => (
        <Banner key={`m-${m.required_by}-${m.requirement}`} tone="red">
          {m.required_by} needs <b>{m.requirement}</b>, which no installable file provides
          {m.available_versions ? ` (available versions: ${m.available_versions})` : ''}.
        </Banner>
      ))}
      {resolution.conflicts.map((c) => (
        <Banner key={`c-${c.required_by}-${c.requirement}`} tone="red">
          {c.required_by} needs <b>{c.requirement}</b>, but version {c.selected_version} was already selected.
        </Banner>
      ))}
      {resolution.cycles.map((c) => (
        <Banner key={c.join('>')} tone="red">Dependency cycle: {c.join(' -> ')}</Banner>
      ))}
    </>
  );
}

function Details({ entry, entries, canInstall, onClose }: { entry: CatalogEntry; entries: CatalogEntry[]; canInstall: boolean; onClose: () => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [target, setTarget] = useState<string | null>(null);
  const [failure, setFailure] = useState('');
  const resolution = useQuery({
    queryKey: ['extension-catalog', 'resolve', entry.file],
    queryFn: () => extensionCatalogApi.resolve(entry.file),
    retry: false,
    gcTime: 0,
  });
  const install = useMutation({
    mutationFn: (file: string) => extensionsApi.install({ plugin_path: file }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['extensions'] });
      queryClient.invalidateQueries({ queryKey: ['extension-catalog'] });
      addToast(res.message, 'success');
      setTarget(null);
    },
    onError: (e) => {
      setTarget(null);
      setFailure(errorText(e, 'Install failed'));
    },
  });
  const loaded = (file: string) => {
    const e = entries.find((x) => x.file === file);
    return Boolean(e && e.loaded_version === e.version);
  };
  const order = resolution.data?.order ?? [];
  // Install strictly in order: only the first file that is not loaded yet can be installed.
  const next = order.find((step) => !loaded(step.file))?.file;

  return (
    <Drawer open onClose={onClose} width={620} title={entry.name ?? entry.file} subtitle={entry.file}>
      <p>{entry.description || 'No description'}</p>
      <p>
        Version {entry.version ?? 'unknown'}
        {entry.author ? ` - ${entry.author}` : ''}
        {entry.category ? ` - ${entry.category}` : ''}
        {entry.available_versions.length > 1 ? ` - versions present: ${entry.available_versions.join(', ')}` : ''}
      </p>
      {entry.errors.map((e) => <Banner key={e} tone="red">{e}</Banner>)}
      {entry.warnings.map((w) => <Banner key={w} tone="amber">{w}</Banner>)}
      {entry.sha256 && (
        <>
          <p className="font-code" style={{ overflowWrap: 'anywhere' }}>SHA-256 {entry.sha256}</p>
          <CopyIconButton text={entry.sha256} label="Copy hash" />
        </>
      )}
      {entry.allowlist === 'not_listed' && (
        <Banner tone="red">The server refuses to run this file. An operator must add its SHA-256 to SIORF_PLUGIN_SHA256_ALLOWLIST (extensions.sha256_allowlist) and restart the API.</Banner>
      )}

      <h3>Install order</h3>
      {resolution.isLoading ? (
        <LoadingBlock cells={0} rows={3} cols={1} />
      ) : resolution.isError ? (
        <ErrorBlock title="Could not resolve dependencies" error={errorText(resolution.error)} onRetry={() => resolution.refetch()} />
      ) : resolution.data ? (
        <>
          <Problems resolution={resolution.data} />
          <ol>
            {order.map((step) => (
              <li key={step.file} style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                <span style={{ flex: 1, overflowWrap: 'anywhere' }}>{step.name} v{step.version} ({step.file})</span>
                {loaded(step.file) ? (
                  <Tag tone="green">Loaded</Tag>
                ) : (
                  <Btn
                    tone="primary"
                    disabled={!canInstall || !resolution.data.resolvable || step.file !== next}
                    title={!canInstall ? 'Needs the system:admin permission' : step.file !== next ? 'Install the items above first' : undefined}
                    onClick={() => { setFailure(''); setTarget(step.file); }}
                  >
                    Install
                  </Btn>
                )}
              </li>
            ))}
          </ol>
        </>
      ) : null}
      {failure && <Banner tone="red">{failure}</Banner>}
      <ConfirmDialog
        open={Boolean(target)}
        title="Run plugin code on the server"
        confirmLabel="Install and run"
        busy={install.isPending}
        onCancel={() => setTarget(null)}
        onConfirm={() => target && install.mutate(target)}
      >
        Load <b>{target}</b>? Its code executes immediately in the API process with full access.
      </ConfirmDialog>
    </Drawer>
  );
}

/** Files present in the server's plugin directory, inspected without executing them. */
export function ExtensionCatalog({ canInstall }: { canInstall: boolean }) {
  const [selected, setSelected] = useState<string | null>(null);
  const catalog = useQuery({ queryKey: ['extension-catalog'], queryFn: () => extensionCatalogApi.list(), retry: false });
  const entries = catalog.data?.entries ?? [];
  const entry = entries.find((e) => e.file === selected);

  return (
    <Panel
      title="Local catalog"
      sub="Python files in the server's plugin directory. They are read, never executed, to build this list. Nothing is downloaded."
      aside={<Btn icon={RefreshCw} onClick={() => void catalog.refetch()} loading={catalog.isFetching}>Rescan</Btn>}
    >
      {catalog.isLoading ? (
        <LoadingBlock cells={0} rows={3} cols={4} />
      ) : catalog.isError ? (
        <ErrorBlock title="Unable to load the catalog" error={errorText(catalog.error)} onRetry={() => catalog.refetch()} />
      ) : (
        <>
          <Banner tone={catalog.data?.allowlist_enforced ? 'green' : 'amber'}>
            {catalog.data?.allowlist_enforced
              ? 'SHA-256 allowlist is enforced: only listed files can run.'
              : 'No SHA-256 allowlist is configured (SIORF_PLUGIN_SHA256_ALLOWLIST), so any file in the plugin directory can be loaded.'}
          </Banner>
          {catalog.data?.truncated && <Banner tone="amber">The directory has too many files; only the first part is listed.</Banner>}
          {entries.length === 0 ? (
            <p className="tz-muted">
              {catalog.data?.directory_exists ? 'The plugin directory contains no plugin files.' : 'The plugin directory does not exist on the server.'}
            </p>
          ) : (
            <div className="adm-tablewrap">
              <table className="tz-table">
                <thead>
                  <tr><th>Name</th><th>Version</th><th>File</th><th>Depends on</th><th>Status</th><th /></tr>
                </thead>
                <tbody>
                  {entries.map((e) => (
                    <tr key={e.file}>
                      <td>{e.name ?? '-'}</td>
                      <td>{e.is_plugin ? e.version : '-'}</td>
                      <td className="font-code">{e.file}</td>
                      <td>{e.dependencies.join(', ') || '-'}</td>
                      <td>{statusTag(e)}</td>
                      <td><Btn onClick={() => setSelected(e.file)} ariaLabel={`Details for ${e.file}`}>Details</Btn></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      {entry && <Details key={entry.file} entry={entry} entries={entries} canInstall={canInstall} onClose={() => setSelected(null)} />}
    </Panel>
  );
}
