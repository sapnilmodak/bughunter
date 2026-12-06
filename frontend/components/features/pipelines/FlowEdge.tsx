'use client';

import { useContext } from 'react';
import { BaseEdge, EdgeLabelRenderer, getSmoothStepPath, type EdgeProps } from '@xyflow/react';
import { Plus, X } from 'lucide-react';
import { useI18n } from '@/lib/pipelines/i18n';
import { EditorContext } from './StageNode';

/**
 * A step edge: a dotted wire that always moves in the direction of the flow. While its target runs,
 * more and faster lights mark the real, current hand-over. The label is how many findings the step
 * before it reported.
 * A selected connection offers to remove it or to put a step in between.
 */
export function FlowEdge({ id, source, target, selected, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, markerEnd, data }: EdgeProps) {
  const editor = useContext(EditorContext);
  const { t } = useI18n();
  const [path, labelX, labelY] = getSmoothStepPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, borderRadius: 18 });
  const { flowing, found, from, to } = (data ?? {}) as { flowing?: boolean; found?: number; from?: string; to?: string };
  // The wire fades from the colour of the step that sends to the colour of the step that receives.
  const paint = `pw-wire-${id.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
  const start = `var(--tone-${from ?? 'teal'})`;
  const end = `var(--tone-${to ?? 'teal'})`;
  return (
    <>
      <linearGradient id={paint} gradientUnits="userSpaceOnUse" x1={sourceX} y1={sourceY} x2={targetX} y2={targetY === sourceY ? targetY + 0.01 : targetY}>
        <stop offset="0" style={{ stopColor: start }} />
        <stop offset="1" style={{ stopColor: end }} />
      </linearGradient>
      <path d={path} className="pw-glow" style={{ stroke: `url(#${paint})` }} aria-hidden />
      <BaseEdge id={id} path={path} className="pw-wire" style={{ stroke: `url(#${paint})` }} markerEnd={markerEnd} interactionWidth={24} />
      {/* One slow light shows the direction; while the next step runs, three fast ones show the hand-over. */}
      {(flowing ? ['0s', '-0.4s', '-0.8s'] : ['0s']).map((begin) => (
        <circle key={`${flowing}${begin}`} className={flowing ? 'pw-dot pw-comet' : 'pw-comet'} r={flowing ? 7 : 5} style={{ fill: end, color: end }} aria-hidden>
          <animateMotion dur={flowing ? '1.2s' : '3.2s'} begin={begin} repeatCount="indefinite" path={path} />
        </circle>
      ))}
      {!selected && found ? (
        <EdgeLabelRenderer>
          <span className="pw-edge-count" style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}>{t('{n} found', { n: found })}</span>
        </EdgeLabelRenderer>
      ) : null}
      {selected && editor?.removeEdge && (
        <EdgeLabelRenderer>
          <div className="pw-edge-tools nodrag nopan" style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}>
            <button type="button" aria-label="Insert a step here" title={t('Insert a step here')}onClick={(e) => { e.stopPropagation(); editor.insertOn?.(source, target, e); }}><Plus aria-hidden /></button>
            <button type="button" aria-label="Remove connection" title={t('Remove connection')}onClick={(e) => { e.stopPropagation(); editor.removeEdge?.(id); }}><X aria-hidden /></button>
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}
