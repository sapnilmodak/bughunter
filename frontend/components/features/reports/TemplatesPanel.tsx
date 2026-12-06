'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Eye, LayoutTemplate, Pencil, Plus, Trash2 } from 'lucide-react';
import { Card, CodeBlock, EmptyBlock, RelTime, SkeletonRows, Tag, pretty } from '@/components/features/scans/TriageKit';
import { QueryError, useGate } from '@/components/features/findings/workflow/shared';
import { reportsApi, type ReportTemplateInput } from '@/lib/api/reports';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/findings/workflow';
import { parseTemplateConfig } from '@/lib/reports/forms';
import { Drawer, Field } from '@/app/(dashboard)/_ops/ops';

const FORMATS = ['html', 'pdf', 'json', 'markdown'];
const EMPTY = { name: '', description: '', format: 'html', config: '{}' };

type Mode = { kind: 'create' } | { kind: 'view' | 'edit'; id: string } | null;

export function TemplatesPanel() {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const noWrite = useGate('reports:generate');
  const [mode, setMode] = useState<Mode>(null);
  const [form, setForm] = useState(EMPTY);
  const [formError, setFormError] = useState('');
  const openId = mode && mode.kind !== 'create' ? mode.id : null;

  const list = useQuery({ queryKey: ['report-templates'], queryFn: () => reportsApi.listTemplates() });
  const detail = useQuery({
    queryKey: ['report-template', openId],
    queryFn: () => reportsApi.getTemplate(openId!),
    enabled: Boolean(openId),
  });

  const done = (message: string) => {
    addToast(message, 'success');
    setMode(null);
    queryClient.invalidateQueries({ queryKey: ['report-templates'] });
    queryClient.invalidateQueries({ queryKey: ['report-template'] });
  };
  const save = useMutation({
    mutationFn: async (body: ReportTemplateInput) => {
      if (mode?.kind === 'edit') await reportsApi.updateTemplate(mode.id, body);
      else await reportsApi.createTemplate(body);
    },
    onSuccess: () => done(mode?.kind === 'edit' ? 'Template updated.' : 'Template created.'),
    onError: (e) => setFormError(errorText(e)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => reportsApi.deleteTemplate(id),
    onSuccess: () => done('Template deleted.'),
    onError: (e) => addToast(errorText(e), 'error'),
  });

  const startCreate = () => {
    setForm(EMPTY);
    setFormError('');
    setMode({ kind: 'create' });
  };
  const startEdit = () => {
    const t = detail.data;
    if (!t) return;
    setForm({ name: t.name, description: t.description || '', format: t.format, config: pretty(t.template_config) || '{}' });
    setFormError('');
    setMode({ kind: 'edit', id: t.template_id });
  };
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    try {
      save.mutate({
        name: form.name.trim(),
        description: form.description.trim() || undefined,
        format: form.format,
        template_config: parseTemplateConfig(form.config),
      });
      setFormError('');
    } catch (error) {
      setFormError(errorText(error));
    }
  };

  const editing = mode?.kind === 'create' || mode?.kind === 'edit';
  const notOwner = 'Only the template owner or a system administrator can change it.';
  const rows = list.data || [];

  return (
    <Card
      title="Report templates"
      icon={LayoutTemplate}
      sub="Visible to all users; only the owner or an administrator can change one. Applied when generating or scheduling a report."
      bodyClass=""
      aside={
        <button type="button" className="tz-btn" data-tone="primary" onClick={startCreate} disabled={Boolean(noWrite)} title={noWrite || undefined}>
          <Plus /> New template
        </button>
      }
    >
      {list.isError ? (
        <QueryError title="Unable to load templates" error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.isLoading && rows.length === 0 ? (
        <EmptyBlock icon={LayoutTemplate} title="No templates" text="Create a template definition to get started." />
      ) : (
        <div className="tz-scroll">
          <table className="tz-table ops-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Format</th>
                <th>Created</th>
                <th className="tz-col-act"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            {list.isLoading ? (
              <SkeletonRows rows={3} cols={4} />
            ) : (
              <tbody>
                {rows.map((t) => (
                  <tr key={t.template_id}>
                    <td>
                      <div className="tz-cell-title">{t.name}</div>
                      {t.description && <div className="tz-cell-sub">{t.description}</div>}
                    </td>
                    <td><Tag>{String(t.format).toUpperCase()}</Tag></td>
                    <td><RelTime value={t.created_at} seconds /></td>
                    <td className="tz-col-act">
                      <span className="tz-group" style={{ flexWrap: 'nowrap' }}>
                        <button type="button" className="tz-btn" onClick={() => setMode({ kind: 'view', id: t.template_id })}>
                          <Eye /> View
                        </button>
                        <button
                          type="button"
                          className="tz-icon-btn"
                          aria-label={`Delete template ${t.name}`}
                          disabled={remove.isPending || Boolean(noWrite) || !t.can_manage}
                          title={noWrite || (t.can_manage ? undefined : notOwner)}
                          onClick={() => window.confirm(`Delete template "${t.name}" for all users?`) && remove.mutate(t.template_id)}
                        >
                          <Trash2 />
                        </button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </table>
        </div>
      )}

      <Drawer
        open={Boolean(mode)}
        onClose={() => setMode(null)}
        title={mode?.kind === 'create' ? 'New template' : mode?.kind === 'edit' ? 'Edit template' : detail.data?.name || 'Template'}
        footer={
          editing ? (
            <>
              <button type="button" className="tz-btn" onClick={() => setMode(null)}>Cancel</button>
              <button type="submit" form="template-form" className="tz-btn" data-tone="primary" disabled={!form.name.trim() || save.isPending}>
                {save.isPending ? 'Saving...' : 'Save'}
              </button>
            </>
          ) : (
            <button type="button" className="tz-btn" data-tone="primary" onClick={startEdit} disabled={!detail.data?.can_manage || Boolean(noWrite)} title={noWrite || (detail.data && !detail.data.can_manage ? notOwner : undefined)}>
              <Pencil /> Edit
            </button>
          )
        }
      >
        {editing ? (
          <form id="template-form" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <Field label="Name">
              <input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
            </Field>
            <Field label="Description">
              <input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
            </Field>
            <Field label="Format">
              <select value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
                {Array.from(new Set([...FORMATS, form.format])).map((f) => <option key={f} value={f}>{f}</option>)}
              </select>
            </Field>
            <Field label="Template configuration (JSON object)" hint='Optional keys: severities, vulnerability_types, min_confidence, max_findings, include_pocs. Example: {"severities": ["critical", "high"]}'>
              <textarea rows={10} spellCheck={false} className="tz-mono" value={form.config} onChange={(e) => setForm({ ...form, config: e.target.value })} />
            </Field>
            {formError && <div className="tz-note" data-tone="red" role="alert">{formError}</div>}
          </form>
        ) : detail.isError ? (
          <QueryError title="Unable to load this template" error={detail.error} onRetry={() => void detail.refetch()} />
        ) : !detail.data ? (
          <span className="tz-skel" style={{ width: '70%' }} />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <dl className="tz-kv">
              <dt>Format</dt>
              <dd>{detail.data.format}</dd>
              <dt>Description</dt>
              <dd>{detail.data.description || '-'}</dd>
              <dt>Updated</dt>
              <dd><RelTime value={detail.data.updated_at} seconds /></dd>
              <dt>Id</dt>
              <dd className="tz-mono">{detail.data.template_id}</dd>
            </dl>
            <CodeBlock title="Configuration" code={pretty(detail.data.template_config)} maxHeight={360} />
          </div>
        )}
      </Drawer>
    </Card>
  );
}
