'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { extensionsApi } from '@/lib/api/extensions';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText, isPluginFileName, parseJsonObject } from '@/lib/admin/areaLogic';
import { Banner, Btn, ConfirmDialog, Drawer, ErrorBlock, Field, LoadingBlock } from '@/components/admin/AdminKit';

export function InstallExtension({ open, onClose }: { open: boolean; onClose: () => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [file, setFile] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [failure, setFailure] = useState('');
  const install = useMutation({
    mutationFn: () => extensionsApi.install({ plugin_path: file.trim() }),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['extensions'] });
      addToast(res.message, 'success');
      setConfirm(false);
      setFile('');
      onClose();
    },
    onError: (e) => {
      setConfirm(false);
      setFailure(errorText(e, 'Install failed'));
    },
  });
  const valid = isPluginFileName(file);

  return (
    <>
      <Drawer
        open={open}
        onClose={onClose}
        title="Install extension"
        subtitle="Loads a Python file that is already in the server's plugin directory."
        footer={
          <>
            <Btn onClick={onClose}>Cancel</Btn>
            <Btn type="submit" form="extension-install-form" tone="primary" disabled={!valid}>Review install</Btn>
          </>
        }
      >
        <Banner tone="red">The plugin&apos;s code runs inside the API process with its full access. Install only files you have reviewed.</Banner>
        <form id="extension-install-form" onSubmit={(e) => { e.preventDefault(); if (valid) { setFailure(''); setConfirm(true); } }}>
          <Field
            label="Plugin file name"
            required
            error={file.trim() && !valid ? 'Enter a .py file name relative to the plugin directory.' : undefined}
            hint="For example my_plugin.py. This page cannot upload files; an operator places them on the server."
          >
            <input value={file} onChange={(e) => setFile(e.target.value)} autoComplete="off" spellCheck={false} />
          </Field>
        </form>
        {failure && <Banner tone="red">{failure}</Banner>}
      </Drawer>
      <ConfirmDialog
        open={open && confirm}
        title="Run plugin code on the server"
        confirmLabel="Install and run"
        busy={install.isPending}
        onCancel={() => setConfirm(false)}
        onConfirm={() => install.mutate()}
      >
        Load <b>{file.trim()}</b>? Its code executes immediately in the API process.
      </ConfirmDialog>
    </>
  );
}

function ConfigEditor({ extensionId, config, onClose }: { extensionId: string; config: Record<string, unknown>; onClose: () => void }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const [text, setText] = useState(() => JSON.stringify(config, null, 2));
  const [problem, setProblem] = useState('');
  const [pending, setPending] = useState<Record<string, unknown> | null>(null);
  const save = useMutation({
    mutationFn: (next: Record<string, unknown>) => extensionsApi.updateConfig(extensionId, next),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['extensions', extensionId, 'config'] });
      addToast(res.message, 'success');
      setPending(null);
      onClose();
    },
    onError: (e) => {
      setPending(null);
      setProblem(errorText(e, 'Could not save the configuration'));
    },
  });
  return (
    <>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          const parsed = parseJsonObject(text);
          if ('error' in parsed) return setProblem(parsed.error);
          setProblem('');
          setPending(parsed.value);
        }}
      >
        <Field label="Configuration (JSON object)" hint="Keys you send are merged into the current configuration; removing a key here does not delete it. Changes are not persisted across a server restart.">
          <textarea className="font-code" rows={14} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
        </Field>
        {problem && <Banner tone="red">{problem}</Banner>}
        <Btn type="submit" tone="primary">Save configuration</Btn>
      </form>
      <ConfirmDialog
        open={Boolean(pending)}
        tone="primary"
        title="Update extension configuration"
        confirmLabel="Apply"
        busy={save.isPending}
        onCancel={() => setPending(null)}
        onConfirm={() => pending && save.mutate(pending)}
      >
        Apply this configuration to <b>{extensionId}</b>? The running plugin uses it immediately.
      </ConfirmDialog>
    </>
  );
}

export function ExtensionConfigDrawer({ extensionId, onClose }: { extensionId: string | null; onClose: () => void }) {
  const q = useQuery({
    queryKey: ['extensions', extensionId, 'config'],
    queryFn: () => extensionsApi.getConfig(extensionId!),
    enabled: Boolean(extensionId),
    retry: false,
    gcTime: 0,
  });
  return (
    <Drawer open={Boolean(extensionId)} onClose={onClose} width={560} title="Extension configuration" subtitle={extensionId}>
      {q.isLoading ? (
        <LoadingBlock cells={0} rows={4} cols={1} />
      ) : q.isError ? (
        <ErrorBlock title="Could not load the configuration" error={errorText(q.error)} onRetry={() => q.refetch()} />
      ) : q.data && extensionId ? (
        <ConfigEditor key={extensionId} extensionId={extensionId} config={q.data.config ?? {}} onClose={onClose} />
      ) : null}
    </Drawer>
  );
}
