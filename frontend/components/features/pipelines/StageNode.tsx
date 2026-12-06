'use client';

import { createContext, useContext, useEffect, useState } from 'react';
import { Handle, Position, type Node, type NodeProps } from '@xyflow/react';
import {
  AlertTriangle, Binary, Boxes, Bug, CheckCircle2, CircleDashed, Cloud, Code2, FileText, Filter, GitBranch, Globe, KeyRound,
  Loader2, Lock, Network, Package, Plus, Puzzle, Radar, ScanSearch, ShieldCheck, Smartphone, Square, Target, UserCheck, Users,
  XCircle, type LucideIcon,
} from 'lucide-react';
import type { EditorOptions, NodeCatalog, RunNode } from '@/lib/api/scan-pipelines';
import { acceptsInput, hasOutput, summarize } from '@/lib/pipelines/graph';
import { STEP_TEXT, useI18n } from '@/lib/pipelines/i18n';
import { LogoRow, STEP_LOGOS } from './Brand';

export type FlowData = {
  nodeType: string;
  label?: string;
  params: Record<string, unknown>;
  run?: RunNode;
  /** While a connection is being dragged: can it end on this node? */
  compatible?: boolean;
  /** Place of the step in the flow, counted from the left. */
  step?: number;
};
export type FlowNode = Node<FlowData, 'stage'>;

export interface Anchor { clientX: number; clientY: number }

export const EditorContext = createContext<{
  catalog: NodeCatalog;
  options: EditorOptions;
  addAfter?: (nodeId: string, at: Anchor) => void;
  insertOn?: (source: string, target: string, at: Anchor) => void;
  removeEdge?: (edgeId: string) => void;
  setParam?: (nodeId: string, key: string, value: unknown) => void;
} | null>(null);

const ICONS: Record<string, LucideIcon> = {
  git_source: GitBranch, recon: Radar, asm: Target, network_discovery: Network, sast: Code2, sca: Package,
  secrets: KeyRound, cspm: Cloud, container: Boxes, code_audit: ScanSearch, web_scan: Globe, authz_diff: Lock,
  auth_dast: UserCheck, scanner_module: Puzzle, purple_phase: Users, mobile: Smartphone, binary: Binary,
  verify: Filter, gate: ShieldCheck, report: FileText,
};

/** Colour family of a step, so kinds of work can be told apart at a glance. */
const TONES: Record<string, string> = {
  git_source: 'violet', recon: 'sky', asm: 'sky', network_discovery: 'sky', sast: 'teal', sca: 'teal', secrets: 'teal',
  cspm: 'teal', container: 'teal', code_audit: 'teal', web_scan: 'blue', authz_diff: 'blue', auth_dast: 'blue',
  scanner_module: 'blue', purple_phase: 'pink', mobile: 'pink', binary: 'pink', verify: 'amber', gate: 'amber', report: 'green',
};
export const toneOf = (type: string) => TONES[type] ?? 'teal';

export function NodeIcon({ type }: { type: string }) {
  const Icon = ICONS[type] ?? Bug;
  return <Icon aria-hidden />;
}

export const message = (error: unknown) => (error as { message?: string } | null)?.message || 'The request failed';

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'] as const;

/** One bar split by severity, with the same information written out in words. */
export function SeverityBar({ counts }: { counts: Record<string, number> }) {
  const { t } = useI18n();
  const shown = SEVERITY_ORDER.filter((s) => counts[s] > 0);
  const total = shown.reduce((sum, s) => sum + counts[s], 0);
  if (!total) return null;
  const serious = (counts.critical ?? 0) + (counts.high ?? 0);
  const label = shown.map((s) => `${t(s)} ${counts[s]}`).join(', ');
  return (
    <div className="pw-sevbar">
      <div className="pw-sevbar-track" role="img" aria-label={label} title={label}>
        {shown.map((s) => <span key={s} data-sev={s} style={{ flexGrow: counts[s] }} />)}
      </div>
      <div className="pw-sevbar-words">
        {serious > 0 && <strong>{t('{n} serious', { n: serious })}</strong>}
        {total - serious > 0 && <span>{t('{n} smaller', { n: total - serious })}</span>}
      </div>
    </div>
  );
}

export function Elapsed({ run, bare }: { run?: RunNode; bare?: boolean }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  const live = run?.status === 'running';
  useEffect(() => {
    if (!live) return undefined;
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [live]);
  if (!run?.started_at) return null;
  const seconds = Math.max(0, Math.round((run.finished_at ?? now) - run.started_at));
  return <>{bare ? '' : ' · '}{seconds}s</>;
}

const STATUS: Record<string, { word: string; icon: LucideIcon }> = {
  pending: { word: 'Waiting', icon: CircleDashed }, running: { word: 'Checking…', icon: Loader2 },
  completed: { word: 'Done', icon: CheckCircle2 }, failed: { word: 'Did not finish', icon: XCircle },
  skipped: { word: 'Skipped', icon: CircleDashed }, cancelled: { word: 'Stopped', icon: Square },
};

const VERDICTS: Record<string, string> = { passed: 'Passed', failed: 'Failed', inconclusive: 'Unclear' };

export function StageNode({ id, data, selected }: NodeProps<FlowNode>) {
  const editor = useContext(EditorContext);
  const { t } = useI18n();
  const catalog = editor?.catalog ?? {};
  const spec = catalog[data.nodeType];
  const text = STEP_TEXT[data.nodeType];
  const run = data.run;
  const summary = summarize(catalog, data.nodeType, data.params, editor?.options ?? {});
  const counts = run?.detail.counts;
  const found = counts ? Object.values(counts).reduce((a, b) => a + b, 0) : null;
  const title = data.label || (text ? t(text.name) : spec?.label ?? data.nodeType);
  // The one thing a person must type is asked on the card itself.
  const ask = spec?.params.find((p) => p.required && p.kind === 'string');
  const status = run ? STATUS[run.status] ?? STATUS.pending : null;
  const StatusIcon = status ? status.icon : summary.missing ? AlertTriangle : CheckCircle2;
  // The chosen settings in words; a step left on its defaults says nothing.
  let plain = '';
  if (data.nodeType === 'gate') {
    const limits = (['critical', 'high', 'medium'] as const).filter((level) => data.params[`max_${level}`] !== null && data.params[`max_${level}`] !== undefined)
      .map((level) => `${t(level)} ${data.params[`max_${level}`]}`);
    plain = limits.length ? t('Allowed: {limits}', { limits: limits.join(' · ') }) : t('No limit');
  } else if (data.nodeType === 'verify') {
    plain = t('Keeps {level} and above', { level: t(String(data.params.min_severity ?? 'low')) });
  } else if (spec?.params.length && summary.text !== 'Default settings') {
    plain = summary.missing ? '' : summary.text === 'File attached' ? t(summary.text) : summary.text;
  }

  return (
    <div className="pw-node" data-tone={toneOf(data.nodeType)} data-status={run?.status} data-verdict={run?.detail.verdict} data-selected={selected} data-compatible={data.compatible} data-setup={!run && summary.missing}>
      {acceptsInput(catalog, data.nodeType) && <Handle type="target" position={Position.Left} />}
      <div className="pw-node-head">
        <span className="pw-node-icon"><NodeIcon type={data.nodeType} /></span>
        <span className="min-w-0 flex-1">
          <span className="pw-node-title block" title={spec?.label}>{title}</span>
          <span className="pw-node-tech block">{data.step ? <b>{data.step}</b> : null}{spec?.label}</span>
        </span>
      </div>
      <div className="pw-node-body">
        {text && <p className="pw-node-does">{t(text.does)}</p>}
        <LogoRow names={STEP_LOGOS[data.nodeType]} />
        {ask && !run ? (
          <input
            className="pw-node-input nodrag nopan" aria-label={`${title}: ${t(ask.label)}`} placeholder={ask.placeholder || t('Type it here')}
            value={String(data.params[ask.key] ?? '')} onKeyDown={(e) => { if (!(e.ctrlKey || e.metaKey)) e.stopPropagation(); }}
            onChange={(e) => editor?.setParam?.(id, ask.key, e.target.value)}
          />
        ) : plain && <p className="pw-node-sub" data-missing={summary.missing} title={summary.text}>{plain}</p>}
        {counts && found && !run?.detail.verdict ? <SeverityBar counts={counts} /> : null}
      </div>
      <div className="pw-node-foot">
        <span className="pw-state" data-status={run?.status ?? (summary.missing ? 'setup' : 'ready')}>
          <StatusIcon aria-hidden className={run?.status === 'running' ? 'animate-spin' : undefined} />
          {status ? t(status.word) : summary.missing ? t('Needs setup') : t('Ready')}
          <Elapsed run={run} />
        </span>
        {run?.detail.verdict ? <span className="pw-verdict" data-verdict={run.detail.verdict}>{t(VERDICTS[run.detail.verdict] ?? run.detail.verdict)}</span>
          : run?.status === 'completed' && counts && !found && spec?.group !== 'Discovery' ? <span className="pw-clean">{t('Nothing found')}</span> : null}
      </div>
      {hasOutput(data.nodeType) && <Handle type="source" position={Position.Right} />}
      {hasOutput(data.nodeType) && editor?.addAfter && (
        <button
          type="button" className="pw-add nodrag nopan" title={t('Add the next step')} aria-label={`Add a step after ${data.label || spec?.label}`}
          onClick={(e) => { e.stopPropagation(); editor.addAfter?.(id, e); }}
        >
          <Plus aria-hidden />
        </button>
      )}
    </div>
  );
}
