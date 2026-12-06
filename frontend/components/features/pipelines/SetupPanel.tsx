'use client';

import { Play, Trash2, X } from 'lucide-react';
import type { EditorOptions, NodeCatalog } from '@/lib/api/scan-pipelines';
import { STEP_TEXT, useI18n } from '@/lib/pipelines/i18n';
import { TargetStatus } from './AuthorizeTarget';
import { Field } from './Inspector';
import { NodeIcon, type FlowNode } from './StageNode';

interface Props {
  catalog: NodeCatalog;
  options: EditorOptions;
  /** The steps that were incomplete when the panel opened; they stay listed while being filled. */
  nodes: FlowNode[];
  ready: boolean;
  onParam: (id: string, key: string, value: unknown) => void;
  onRemove: (id: string) => void;
  onRun: () => void;
  onClose: () => void;
}

/** Everything a pipeline still needs before it can run, fillable in one place. */
export function SetupPanel({ catalog, options, nodes, ready, onParam, onRemove, onRun, onClose }: Props) {
  const { t } = useI18n();
  return (
    <div className="gd-shade" onClick={onClose}>
      <aside
        className="pw pw-setup" role="dialog" aria-modal="true" aria-label="Finish setup" onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => { e.stopPropagation(); if (e.key === 'Escape') onClose(); }}
      >
        <div className="pw-section">
          <button type="button" autoFocus className="pw-btn gd-close" data-icon="true" aria-label="Close" onClick={onClose}><X aria-hidden /></button>
          <p className="pw-side-title">{t('Finish setup to run')}</p>
          <p className="pw-help mt-1">{t('Fill what these steps need, or remove a step you do not want.')}</p>
        </div>
        {nodes.map((node) => {
          const spec = catalog[node.data.nodeType];
          return (
            <section key={node.id} className="pw-section" aria-label={spec?.label}>
              <div className="mb-3 flex items-center gap-2">
                <span className="pw-node-icon"><NodeIcon type={node.data.nodeType} /></span>
                <strong className="flex-1 text-sm">{t(STEP_TEXT[node.data.nodeType]?.name ?? spec?.label ?? '')}</strong>
                <button type="button" className="pw-btn" onClick={() => onRemove(node.id)}><Trash2 aria-hidden /> {t('Remove step')}</button>
              </div>
              {spec?.params.filter((p) => p.required).map((p) => (
                <Field key={`${node.id}-${p.key}`} spec={p} options={options} value={node.data.params[p.key]} onChange={(v) => onParam(node.id, p.key, v)} />
              ))}
              <TargetStatus type={node.data.nodeType} params={node.data.params} />
            </section>
          );
        })}
        <div className="pw-section pw-setup-foot">
          {!nodes.length && <p className="pw-help">{t('No step is left that needs setup.')}</p>}
          <button type="button" className="pw-btn" data-tone="primary" disabled={!ready} onClick={onRun}><Play aria-hidden /> {t('Run now')}</button>
          {!ready && nodes.length > 0 && <span className="pw-help">{t('Complete the required fields marked *.')}</span>}
        </div>
      </aside>
    </div>
  );
}
