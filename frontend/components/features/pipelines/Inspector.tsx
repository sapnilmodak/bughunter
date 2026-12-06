'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Copy, Download, Trash2 } from 'lucide-react';
import {
  scanPipelinesApi, type EditorOptions, type NodeCatalog, type NodeParamSpec, type PipelineRun,
} from '@/lib/api/scan-pipelines';
import { recordHref } from '@/lib/pipelines/graph';
import { STEP_TEXT, useI18n } from '@/lib/pipelines/i18n';
import { TargetStatus } from './AuthorizeTarget';
import { Elapsed, NodeIcon, SEVERITY_ORDER, message, toneOf, type FlowNode } from './StageNode';

export function download(filename: string, content: string, type: string) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

interface Props {
  catalog: NodeCatalog;
  options: EditorOptions;
  node: FlowNode | null;
  run: PipelineRun | null;
  onParam: (id: string, key: string, value: unknown) => void;
  onLabel: (id: string, label: string) => void;
  onDuplicate: (node: FlowNode) => void;
  onRemove: (id: string) => void;
}

/** The right-hand panel: settings and results of the selected node, otherwise a summary of the run. */
export function Inspector({ catalog, options, node, run, onParam, onLabel, onDuplicate, onRemove }: Props) {
  const { t } = useI18n();
  if (!node) return null;
  const spec = catalog[node.data.nodeType];
  const text = STEP_TEXT[node.data.nodeType];
  const state = run?.nodes[node.id];
  return (
    <>
      <div className="pw-section pw-side-head" data-tone={toneOf(node.data.nodeType)}>
        <span className="pw-node-icon"><NodeIcon type={node.data.nodeType} /></span>
        <p className="pw-side-title">{text ? t(text.name) : spec?.label}</p>
        <p className="pw-help">{spec?.label}</p>
        <p className="pw-help mt-1">{text ? t(text.does) : spec?.description}</p>
        {text && <p className="pw-help mt-1">{spec?.description}</p>}
      </div>
      {spec && spec.params.length > 0 && (
        <div className="pw-section">
          <p className="pw-label">{t('Settings')}</p>
          {spec.params.map((p) => (
            <Field key={`${node.id}-${p.key}`} spec={p} options={options} value={node.data.params[p.key]} onChange={(v) => onParam(node.id, p.key, v)} />
          ))}
          <TargetStatus key={node.id} type={node.data.nodeType} params={node.data.params} />
          {spec.permission && <p className="pw-help mt-2">{t('Requires the {permission} permission.', { permission: spec.permission })}</p>}
        </div>
      )}
      {state && (
        <div className="pw-section">
          <p className="pw-label">{t('Result')}</p>
          <p className="pw-state" data-status={state.status}>{t(state.status)}<Elapsed run={state} /></p>
          {state.error && <p role="alert" className="mt-2 text-xs" style={{ color: 'var(--red)' }}>{state.error}</p>}
          {state.detail.verdict && (
            <p className="mt-2"><span className="pw-verdict text-xs" data-verdict={state.detail.verdict}>{t(`Gate ${state.detail.verdict}`)}</span></p>
          )}
          {state.detail.breaches?.map((b) => <p key={b} className="pw-help mt-1">{b}</p>)}
          {state.detail.summary && <p className="pw-help mt-2">{state.detail.summary}</p>}
          {state.detail.counts && <Counts counts={state.detail.counts} />}
          {state.detail.incomplete?.map((r) => <p key={r} className="mt-1 text-xs" style={{ color: 'var(--amber)' }}>{r}</p>)}
          {state.detail.resolved_ref && <p className="pw-help mt-2">Commit {state.detail.resolved_ref}</p>}
          <div className="mt-2 flex flex-col gap-1">
            {(state.detail.scan_ids ?? (state.detail.scan_id ? [state.detail.scan_id] : [])).map((record, i, all) => {
              const href = recordHref(node.data.nodeType, record);
              return href ? <Link key={record} href={href} className="pw-link">{t('Open scan record')}{all.length > 1 ? ` ${i + 1}` : ''}</Link> : null;
            })}
          </div>
          {state.detail.markdown && (
            <div className="mt-3 space-y-2">
              <button type="button" className="pw-btn" onClick={() => download(`pipeline-report-${node.id}.md`, state.detail.markdown as string, 'text/markdown')}>
                <Download aria-hidden /> {t('Download report')}
              </button>
              <div className="pw-preview">{state.detail.markdown}</div>
            </div>
          )}
        </div>
      )}
      <div className="pw-section">
        <label className="pw-field">
          <span>{t('Your name for this step')}</span>
          <input aria-label="Your name for this step" className="pw-control" value={node.data.label ?? ''} maxLength={60} placeholder={text ? t(text.name) : spec?.label} onChange={(e) => onLabel(node.id, e.target.value)} />
        </label>
        <div className="flex gap-2">
          <button type="button" className="pw-btn" onClick={() => onDuplicate(node)}><Copy aria-hidden /> {t('Duplicate')}</button>
          <button type="button" className="pw-btn" data-tone="danger" onClick={() => onRemove(node.id)}><Trash2 aria-hidden /> {t('Remove')}</button>
        </div>
      </div>
    </>
  );
}

function Counts({ counts }: { counts: Record<string, number> }) {
  const { t } = useI18n();
  const keys = Object.keys(counts);
  const severities = keys.every((k) => (SEVERITY_ORDER as readonly string[]).includes(k));
  const shown = severities ? SEVERITY_ORDER.filter((s) => s in counts) : keys;
  if (!shown.length) return <p className="pw-help mt-2">{t('Nothing was reported.')}</p>;
  return (
    <dl className="pw-kv mt-2">
      {shown.map((k) => (
        <div key={k} className="contents">
          <dt className="capitalize">{t(k.replace(/_/g, ' '))}</dt>
          <dd>{counts[k]}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Field({ spec, options, value, onChange }: { spec: NodeParamSpec; options: EditorOptions; value: unknown; onChange: (v: unknown) => void }) {
  const { t } = useI18n();
  const [progress, setProgress] = useState<number | null>(null);
  const [fileName, setFileName] = useState('');
  const [error, setError] = useState('');
  const label = `${t(spec.label)}${spec.required ? ' *' : ''}`;
  const text = value === null || value === undefined ? '' : String(value);

  if (spec.kind === 'boolean') {
    return (
      <label className="pw-field" data-inline="true">
        <input type="checkbox" checked={Boolean(value)} onChange={(e) => onChange(e.target.checked)} /> {label}
      </label>
    );
  }

  const upload = async (file: File) => {
    setError('');
    setProgress(0);
    try {
      const stored = await scanPipelinesApi.uploadFile(file, setProgress);
      setFileName(stored.original_filename);
      onChange(stored.file_id);
    } catch (e) {
      setError(message(e));
    } finally {
      setProgress(null);
    }
  };

  let control;
  if (spec.kind === 'select' || spec.kind === 'choice') {
    const items = spec.kind === 'select' ? (spec.options ?? []).map((o) => ({ value: o, label: o })) : options[spec.source ?? ''] ?? [];
    const missing = text && !items.some((i) => i.value === text);
    control = (
      <select className="pw-control" value={text} onChange={(e) => onChange(e.target.value)}>
        {spec.kind === 'choice' && <option value="">{t(items.length ? 'Select…' : 'Nothing available yet')}</option>}
        {missing && <option value={text}>{text} (not available)</option>}
        {items.map((i) => <option key={i.value} value={i.value}>{i.label}</option>)}
      </select>
    );
  } else if (spec.kind === 'text') {
    control = <textarea className="pw-control" value={text} placeholder={spec.placeholder} onChange={(e) => onChange(e.target.value)} />;
  } else if (spec.kind === 'file') {
    control = (
      <>
        <input className="pw-control" type="file" accept={spec.accept || undefined} onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); }} />
        {progress !== null && <span>{t('Uploading…')} {progress}%</span>}
        {progress === null && text ? <span className="break-all">Attached: {fileName || text}</span> : null}
        {error && <span role="alert" style={{ color: 'var(--red)' }}>{error}</span>}
      </>
    );
  } else {
    control = (
      <input
        className="pw-control"
        type={spec.kind === 'number' ? 'number' : 'text'}
        min={spec.kind === 'number' ? 0 : undefined}
        value={text}
        placeholder={spec.placeholder || (spec.kind === 'number' ? t('No limit') : '')}
        onChange={(e) => onChange(
          spec.kind === 'number' ? (e.target.value === '' ? null : Math.trunc(Number(e.target.value))) : e.target.value,
        )}
      />
    );
  }
  return (
    <label className="pw-field">
      <span>{label}</span>
      {control}
    </label>
  );
}
