'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { templatesApi, Template, TemplateCreate } from '@/lib/api/templates';
import { NeonButton } from '@/components/ui/NeonButton';
import { useRouter } from 'next/navigation';
import { FileText, Plus, Trash2, Edit, Eye, AlertTriangle, RefreshCw, SearchX, Play } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { Btn } from '@/components/admin/AdminKit';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { CodeBlock, EmptyBlock, RelTime, SkeletonRows, StripCell, Tag, pretty } from '@/components/features/scans/TriageKit';
import { Drawer, Field, RowMenu, SearchBox } from '../_ops/ops';
import { CampaignScope, useCampaignScope } from '@/components/features/scans/CampaignScope';

const templateSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  description: z.string().optional(),
});

type TemplateForm = z.infer<typeof templateSchema>;

export default function TemplatesPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingTemplate, setEditingTemplate] = useState<Template | null>(null);
  const [q, setQ] = useState('');
  const [viewing, setViewing] = useState<string | null>(null);
  const [configText, setConfigText] = useState('{}');
  const [configError, setConfigError] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const { data: templates, isLoading, isError, refetch } = useQuery({
    queryKey: ['templates'],
    queryFn: () => templatesApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: (data: TemplateCreate) => templatesApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['templates'] });
      setShowCreateModal(false);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<TemplateCreate> }) =>
      templatesApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['templates'] });
      setEditingTemplate(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => templatesApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['templates'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
    setValue,
  } = useForm<TemplateForm>({
    resolver: zodResolver(templateSchema),
    defaultValues: {
      name: '',
      description: '',
    },
  });

  const onSubmit = (data: TemplateForm) => {
    let config: Record<string, any>;
    try {
      config = configText.trim() ? JSON.parse(configText) : {};
    } catch {
      setConfigError('Configuration must be valid JSON.');
      return;
    }
    if (config === null || Array.isArray(config) || typeof config !== 'object') {
      setConfigError('Configuration must be a JSON object, e.g. {"target": "{target}"}.');
      return;
    }
    setConfigError(null);
    const templateData: TemplateCreate = {
      name: data.name,
      description: data.description,
      config,
    };

    if (editingTemplate) {
      updateMutation.mutate({ id: editingTemplate.template_id, data: templateData });
    } else {
      createMutation.mutate(templateData);
    }
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    setEditingTemplate(null);
    setConfigText('{}');
    setConfigError(null);
    reset();
  };

  const startEdit = (template: Template) => {
    setEditingTemplate(template);
    setValue('name', template.name);
    setValue('description', template.description || '');
    setConfigText(pretty(template.config || {}));
    setConfigError(null);
    setShowCreateModal(true);
  };

  const all: Template[] = templates || [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((t) => `${t.name} ${t.description || ''} ${Object.keys(t.config || {}).join(' ')}`.toLowerCase().includes(needle));
  }, [all, q]);
  const withConfig = all.filter((t) => t.config && Object.keys(t.config).length > 0).length;

  const [runTemplate, setRunTemplate] = useState<Template | null>(null);
  const [runVars, setRunVars] = useState<Record<string, string>>({});
  const router = useRouter();
  const campaignScope = useCampaignScope();

  /** `{name}` placeholders found in the saved config (the backend substitutes these), minus `target`. */
  const runPlaceholders = useMemo(() => {
    if (!runTemplate) return [] as string[];
    const found = new Set<string>();
    for (const m of JSON.stringify(runTemplate.config || {}).matchAll(/\{([A-Za-z_][\w-]*)\}/g)) found.add(m[1]);
    found.delete('target');
    return Array.from(found);
  }, [runTemplate]);
  const configTarget = typeof runTemplate?.config?.target === 'string' && !/\{[^}]+\}/.test(runTemplate.config.target) ? (runTemplate.config.target as string) : '';

  const runMutation = useMutation({
    mutationFn: ({ id, vars }: { id: string; vars: Record<string, string> }) =>
      templatesApi.runScan(id, vars, campaignScope.selection),
    onSuccess: (scan) => {
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      setRunTemplate(null);
      router.push(`/scans/${scan.job_id}`);
    },
  });

  const openRun = (template: Template) => {
    runMutation.reset();
    setRunVars({});
    setRunTemplate(template);
  };

  const runTargetValue = (runVars.target ?? configTarget).trim();
  const runMissing = !runTargetValue || runPlaceholders.some((k) => !(runVars[k] ?? '').trim());
  const runError = (() => {
    const e = runMutation.error as any;
    if (!e) return null;
    const d = e?.response?.data?.detail ?? e?.message;
    return typeof d === 'string' ? d : 'Could not start the scan.';
  })();

  const openCreate = () => {
    setEditingTemplate(null);
    setConfigText('{}');
    setConfigError(null);
    reset();
    setShowCreateModal(true);
  };

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Scan Templates']} title="Scan Templates" icon={FileText} subtitle="Create and manage reusable scan templates" actions={<><NeonButton onClick={openCreate}>
          <Plus className="w-4 h-4 mr-2" />
          Create Template
        </NeonButton></>} />

      <div className="tz-strip" aria-label="Template summary">
        <StripCell label="Templates" sub="Reusable scan presets">{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="With configuration" sub="Carry scan options">{isLoading ? '-' : withConfig}</StripCell>
        <StripCell label="Description only" sub="No saved options">{isLoading ? '-' : all.length - withConfig}</StripCell>
      </div>

      <section className="tz-card" aria-label="Scan templates">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search templates..." label="Search templates" />
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load templates" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q ? SearchX : FileText} title={q ? 'No templates match' : 'No scan templates'} text={q ? 'Try a different search.' : 'Save a scan configuration as a template to reuse it.'}>
            {!q && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={openCreate}>
                <Plus /> Create Template
              </button>
            )}
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Description</th>
                  <th>Options</th>
                  <th>Created</th>
                  <th className="tz-col-act">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={6} cols={5} />
              ) : (
                <tbody>
                  {rows.map((template) => {
                    const keys = Object.keys(template.config || {});
                    return (
                      <tr key={template.template_id} className="tz-row" onClick={() => setViewing(template.template_id)}>
                        <td>
                          <span className="ops-ico-cell">
                            <span className="ops-fileico" data-tone="accent"><FileText /></span>
                            <span className="tz-cell-title" title={template.name}>{template.name}</span>
                          </span>
                        </td>
                        <td>
                          <span className="tz-muted tz-ellipsis" style={{ maxWidth: 380 }} title={template.description}>
                            {template.description || 'No description'}
                          </span>
                        </td>
                        <td>
                          <span className="tz-group">
                            {keys.length === 0 && <span className="tz-muted">-</span>}
                            {keys.slice(0, 3).map((k) => <Tag key={k}>{k}</Tag>)}
                            {keys.length > 3 && <Tag>+{keys.length - 3}</Tag>}
                          </span>
                        </td>
                        <td><RelTime value={template.created_at} seconds /></td>
                        <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                          <RowMenu
                            label={`Actions for ${template.name}`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setViewing(template.template_id) },
                              { label: 'Run scan', icon: Play, onClick: () => openRun(template) },
                              { label: 'Edit', icon: Edit, onClick: () => startEdit(template) },
                              {
                                label: 'Delete',
                                icon: Trash2,
                                danger: true,
                                onClick: () => {
                                  if (confirm('Are you sure you want to delete this template?')) {
                                    deleteMutation.mutate(template.template_id);
                                  }
                                },
                              },
                            ]}
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <Drawer
        open={Boolean(runTemplate)}
        onClose={() => setRunTemplate(null)}
        title="Run scan from template"
        sub={runTemplate?.name}
        width={460}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={() => setRunTemplate(null)}>
              Cancel
            </button>
            <button
              type="submit"
              form="template-run-form"
              className="tz-btn"
              data-tone="primary"
              disabled={runMissing || runMutation.isPending}
            >
              <Play /> {runMutation.isPending ? 'Starting...' : 'Start scan'}
            </button>
          </>
        }
      >
        {runTemplate && (
          <form
            id="template-run-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (runMissing || !runTemplate) return;
              runMutation.mutate({
                id: runTemplate.template_id,
                vars: { ...runVars, target: runTargetValue },
              });
            }}
            style={{ display: 'flex', flexDirection: 'column', gap: 16 }}
          >
            <Field label="Target" hint="URL, hostname or IP you are authorised to scan.">
              <input
                value={runVars.target ?? configTarget}
                onChange={(e) => setRunVars((v) => ({ ...v, target: e.target.value }))}
                placeholder="https://app.example.com"
                autoFocus
                spellCheck={false}
              />
            </Field>
            {runPlaceholders.map((k) => (
              <Field key={k} label={k.replace(/[_-]/g, ' ')} hint={`Replaces {${k}} in the template.`}>
                <input value={runVars[k] ?? ''} onChange={(e) => setRunVars((v) => ({ ...v, [k]: e.target.value }))} spellCheck={false} />
              </Field>
            ))}
            <CampaignScope scope={campaignScope} />
            {runError && (
              <div role="alert" style={{ fontSize: 13, color: 'var(--red)' }}>
                {runError}
              </div>
            )}
            {Object.keys(runTemplate.config || {}).length > 0 && (
              <CodeBlock title="Template options" code={pretty(runTemplate.config)} maxHeight={220} />
            )}
          </form>
        )}
      </Drawer>

      <RecordDrawer
        id={viewing}
        queryKey="templates"
        fetcher={() => templatesApi.get(viewing!)}
        title="Scan template"
        onClose={() => setViewing(null)}
        rows={(t) => [
          { label: 'Template ID', value: t.template_id, mono: true },
          { label: 'Name', value: t.name },
          { label: 'Description', value: t.description || 'No description' },
          { label: 'Owner', value: t.user_id, mono: true },
          { label: 'Created', value: when(t.created_at) },
          { label: 'Updated', value: when(t.updated_at) },
        ]}
        actions={(t) => (
          <>
            <Btn icon={Play} onClick={() => { setViewing(null); openRun(t); }}>Run scan</Btn>
            <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(t); }}>Edit</Btn>
          </>
        )}
      >
        {(t) => <CodeBlock title="Configuration" code={pretty(t.config || {})} maxHeight={320} />}
      </RecordDrawer>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title={editingTemplate ? 'Edit Template' : 'Create Template'}
        sub={editingTemplate ? editingTemplate.template_id : 'A reusable scan preset.'}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={closeDrawer}>
              Cancel
            </button>
            <button type="submit" form="template-form" className="tz-btn" data-tone="primary" disabled={createMutation.isPending || updateMutation.isPending}>
              {editingTemplate
                ? updateMutation.isPending
                  ? 'Updating...'
                  : 'Update'
                : createMutation.isPending
                ? 'Creating...'
                : 'Create'}
            </button>
          </>
        }
      >
        <form id="template-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Name" error={errors.name?.message}>
            <input {...register('name')} placeholder="Template Name" />
          </Field>
          <Field label="Description">
            <textarea {...register('description')} placeholder="Template description" rows={3} />
          </Field>
          <Field label="Configuration (JSON)" hint='Scan options saved with the template. Use {placeholder} for values filled in at run time, e.g. {"target": "{target}"}.' error={configError ?? undefined}>
            <textarea
              value={configText}
              onChange={(e) => { setConfigText(e.target.value); setConfigError(null); }}
              placeholder='{"target": "{target}"}'
              rows={8}
              spellCheck={false}
              style={{ fontFamily: 'var(--font-mono, monospace)', fontSize: 13 }}
            />
          </Field>
        </form>
      </Drawer>
    </div>
  );
}
