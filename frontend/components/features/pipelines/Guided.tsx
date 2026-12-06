'use client';

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle, ArrowLeft, ArrowRight, Check, CircleDashed, Code2, Download, Globe, Loader2, Package,
  Play, RotateCcw, ShieldAlert, ShieldCheck, ShieldQuestion, Smartphone, Square, X, XCircle, type LucideIcon,
} from 'lucide-react';
import { scanPipelinesApi, type Finding, type NodeCatalog, type PipelineRun } from '@/lib/api/scan-pipelines';
import {
  CHECK_NAMES, DEPTHS, GOALS, POLICY, adviceFor, buildGuidedGraph, compareRuns, countsOf, findingsOf, guidedName,
  missingChecks, practiceRun, readRun, type Depth, type Goal, type Outcome,
} from '@/lib/pipelines/guided';
import { recordHref } from '@/lib/pipelines/graph';
import { blockedTarget } from '@/lib/pipelines/authorize';
import { useI18n } from '@/lib/pipelines/i18n';
import { AuthorizeTarget } from './AuthorizeTarget';
import { download } from './Inspector';
import { GOAL_LOGOS, HeroFlow, LogoRow } from './Brand';
import { Journey } from './Journey';
import { SEVERITY_ORDER, message } from './StageNode';
import './pipelines.css';

const GOAL_ICONS: Record<string, LucideIcon> = { code: Code2, dependencies: Package, website: Globe, mobile: Smartphone };
const OUTCOME_ICONS: Record<Outcome, LucideIcon> = {
  running: Loader2, blocked: ShieldAlert, safe: ShieldCheck, unsure: ShieldQuestion, failed: XCircle, cancelled: Square,
};

type View = { name: 'home' } | { name: 'setup'; goal: Goal } | { name: 'run'; runId: string } | { name: 'practice' };

export function Guided({ catalog }: { catalog: NodeCatalog }) {
  const [view, setView] = useState<View>({ name: 'home' });
  const { t } = useI18n();
  return (
    <div className="gd">
      {view.name !== 'home' && (
        <button type="button" className="pw-btn gd-back" onClick={() => setView({ name: 'home' })}><ArrowLeft aria-hidden /> {t('All checks')}</button>
      )}
      {view.name === 'home' && <Home onGoal={(goal) => setView({ name: 'setup', goal })} onOpen={(runId) => setView({ name: 'run', runId })} onPractice={() => setView({ name: 'practice' })} />}
      {view.name === 'setup' && <Setup catalog={catalog} goal={view.goal} onStarted={(runId) => setView({ name: 'run', runId })} />}
      {view.name === 'run' && <LiveRun key={view.runId} runId={view.runId} onRun={(runId) => setView({ name: 'run', runId })} />}
      {view.name === 'practice' && (
        <>
          <div className="gd-practice" role="note">{t('Practice mode · sample data only · nothing is scanned')}</div>
          <Result run={practiceRun()} />
        </>
      )}
    </div>
  );
}

function Home({ onGoal, onOpen, onPractice }: { onGoal: (g: Goal) => void; onOpen: (runId: string) => void; onPractice: () => void }) {
  const { lang, t } = useI18n();
  const list = useQuery({ queryKey: ['pipeline-list'], queryFn: () => scanPipelinesApi.list() });
  const recent = useQuery({
    queryKey: ['pipeline-runs', 'recent', list.data?.slice(0, 6).map((p) => p.pipeline_id)],
    queryFn: async () => {
      const all = await Promise.all((list.data ?? []).slice(0, 6).map((p) => scanPipelinesApi.runs(p.pipeline_id)));
      return all.flatMap((runs) => runs.slice(0, 1)).sort((a, b) => b.created_at - a.created_at);
    },
    enabled: Boolean(list.data?.length),
    refetchInterval: (q) => (q.state.data?.some((r) => r.status === 'running') ? 3000 : false),
  });
  return (
    <>
      <HeroFlow />
      <header className="gd-hero">
        <h2>{t('What do you want to check?')}</h2>
        <p>{t('Pick one. You will get a clear answer and the next step. No security knowledge needed.')}</p>
      </header>
      <div className="gd-goals">
        {GOALS.map((goal) => {
          const Icon = GOAL_ICONS[goal.key] ?? ShieldCheck;
          return (
            <button key={goal.key} type="button" className="gd-goal" data-goal={goal.key} onClick={() => onGoal(goal)}>
              <span className="gd-goal-icon"><Icon aria-hidden /></span>
              <span className="gd-goal-title">{t(goal.title)}</span>
              <span className="gd-goal-promise">{t(goal.promise)}</span>
              <LogoRow names={GOAL_LOGOS[goal.key]} />
              <span className="gd-goal-cta">{t('Start')} <ArrowRight aria-hidden /></span>
            </button>
          );
        })}
      </div>
      <p className="gd-muted">
        {t('First time here?')} <button type="button" className="pw-link" onClick={onPractice}>{t('Try practice mode')}</button> {t('with sample data. Nothing is scanned.')}
      </p>
      {(recent.data?.length ?? 0) > 0 && (
        <section className="gd-card">
          <h3>{t('Recent checks')}</h3>
          {recent.data?.map((run) => (
            <button key={run.run_id} type="button" className="gd-row" onClick={() => onOpen(run.run_id)}>
              <span className="gd-pill" data-outcome={run.status === 'running' ? 'running' : run.verdict === 'failed' ? 'blocked' : run.verdict === 'passed' && run.status === 'completed' ? 'safe' : 'unsure'}>
                {t(run.status === 'running' ? 'Checking' : run.verdict === 'failed' ? 'Blocked' : run.verdict === 'passed' && run.status === 'completed' ? 'Passed' : run.status === 'cancelled' ? 'Stopped' : 'Unclear')}
              </span>
              <span className="gd-row-title">{run.name}</span>
              <span className="gd-muted">{new Date(run.created_at * 1000).toLocaleString(lang === 'ja' ? 'ja-JP' : undefined)}</span>
            </button>
          ))}
        </section>
      )}
    </>
  );
}

function Setup({ catalog, goal, onStarted }: { catalog: NodeCatalog; goal: Goal; onStarted: (runId: string) => void }) {
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const [value, setValue] = useState('');
  const [fileName, setFileName] = useState('');
  const [depth, setDepth] = useState<Depth>('standard');
  const [settled, setSettled] = useState('');
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState('');

  // The check below runs once typing pauses.
  useEffect(() => {
    const timer = window.setTimeout(() => setSettled(value.trim()), 500);
    return () => window.clearTimeout(timer);
  }, [value]);

  const graph = useMemo(() => (settled ? buildGuidedGraph(catalog, goal, depth, settled) : null), [catalog, goal, depth, settled]);
  const check = useQuery({
    queryKey: ['pipeline-preflight', goal.key, depth, settled],
    queryFn: () => scanPipelinesApi.preflight(graph as NonNullable<typeof graph>),
    enabled: Boolean(graph),
    retry: false,
  });
  const current = settled === value.trim();
  const ready = Boolean(graph) && current && check.data?.ok === true;

  const start = useMutation({
    mutationFn: async () => {
      const name = guidedName(goal, depth, settled, fileName);
      const existing = (await scanPipelinesApi.list()).find((p) => p.name === name);
      const saved = existing
        ? await scanPipelinesApi.update(existing.pipeline_id, name, graph as NonNullable<typeof graph>)
        : await scanPipelinesApi.create(name, graph as NonNullable<typeof graph>);
      return scanPipelinesApi.start(saved.pipeline_id);
    },
    onSuccess: (run) => {
      queryClient.invalidateQueries({ queryKey: ['pipeline-list'] });
      queryClient.invalidateQueries({ queryKey: ['pipeline-runs'] });
      onStarted(run.run_id);
    },
  });

  const upload = async (file: File) => {
    setUploadError('');
    setUploading(true);
    try {
      const stored = await scanPipelinesApi.uploadFile(file);
      setFileName(stored.original_filename);
      setValue(stored.file_id);
      setSettled(stored.file_id);
    } catch (e) {
      setUploadError(message(e));
    } finally {
      setUploading(false);
    }
  };

  const checks = goal.checks[depth];
  return (
    <>
      <header className="gd-hero">
        <h2>{t(goal.title)}</h2>
        <p>{t(goal.promise)}</p>
      </header>

      <Journey goal={goal.key} target={fileName || value.trim()} checks={goal.checks[depth]} />

      <section className="gd-card" data-step="1">
        <h3><span className="gd-num">1</span> {t(goal.input.label)}</h3>
        {goal.input.kind === 'file' ? (
          <input aria-label={goal.input.label} className="pw-control gd-input" type="file" accept={goal.input.accept} onChange={(e) => { const f = e.target.files?.[0]; if (f) void upload(f); }} />
        ) : (
          <input aria-label={goal.input.label} className="pw-control gd-input" value={value} placeholder={goal.input.placeholder} onChange={(e) => setValue(e.target.value)} />
        )}
        <p className="gd-muted">{uploading ? t('Uploading…') : fileName ? `✓ ${fileName}` : t(goal.input.help)}</p>
        {uploadError && <p role="alert" className="gd-bad">{uploadError}</p>}
      </section>

      <section className="gd-card" data-step="2">
        <h3><span className="gd-num">2</span> {t('How carefully?')}</h3>
        <div className="gd-choices" role="radiogroup" aria-label="How carefully?">
          {DEPTHS.map((d) => (
            <button key={d.key} type="button" role="radio" aria-checked={depth === d.key} className="gd-choice" onClick={() => setDepth(d.key)}>
              <strong>{t(d.title)}{d.key === 'standard' && <em>{t('Recommended')}</em>}</strong>
              <span>{t(d.help)}</span>
            </button>
          ))}
        </div>
        <p className="gd-muted">{t('Will run:')} {checks.map((c) => t(CHECK_NAMES[c] ?? c)).join(', ')}. {t(POLICY[depth].text)}</p>
      </section>

      <section className="gd-card" data-step="3">
        <h3><span className="gd-num">3</span> {t('Before you can run')}</h3>
        <ul className="gd-checklist" aria-live="polite">
          <li data-state={value.trim() ? 'ok' : 'wait'}>{value.trim() ? <Check aria-hidden /> : <CircleDashed aria-hidden />} {t(value.trim() ? 'Target given' : goal.input.label)}</li>
          <li data-state={ready ? 'ok' : check.data && !check.data.ok && current ? 'bad' : 'wait'}>
            {ready ? <Check aria-hidden /> : check.data && !check.data.ok && current ? <AlertTriangle aria-hidden /> : check.isFetching ? <Loader2 className="animate-spin" aria-hidden /> : <CircleDashed aria-hidden />}
            {' '}{ready ? t('You are allowed to run this check') : check.data && !check.data.ok && current ? check.data.problem : t(check.isFetching ? 'Asking the server…' : 'Permission and target check')}
          </li>
        </ul>
        {check.data && !check.data.ok && current && blockedTarget(check.data.problem ?? '') && (
          <div className="space-y-2">
            <p className="gd-muted">{t('Only approved targets can be tested. No scan has started.')}</p>
            <AuthorizeTarget key={settled} target={blockedTarget(check.data.problem ?? '') as string} onAuthorized={() => void check.refetch()} />
          </div>
        )}
        {(check.isError || start.isError) && <p role="alert" className="gd-bad">{message(check.error || start.error)}</p>}
        <button type="button" className="pw-btn gd-go" data-tone="primary" disabled={!ready || start.isPending} onClick={() => start.mutate()}>
          {start.isPending ? <Loader2 className="animate-spin" aria-hidden /> : <Play aria-hidden />} {t('Start check')}
        </button>
      </section>
    </>
  );
}

function LiveRun({ runId, onRun }: { runId: string; onRun: (runId: string) => void }) {
  const queryClient = useQueryClient();
  const { t } = useI18n();
  const run = useQuery({
    queryKey: ['pipeline-run', runId],
    queryFn: () => scanPipelinesApi.run(runId),
    refetchInterval: (q) => (q.state.data && q.state.data.status !== 'running' ? false : 1500),
  });
  const history = useQuery({
    queryKey: ['pipeline-runs', run.data?.pipeline_id, run.data?.status],
    queryFn: () => scanPipelinesApi.runs(run.data?.pipeline_id as string),
    enabled: Boolean(run.data) && run.data?.status !== 'running',
  });
  const previousId = history.data?.find((r) => r.created_at < (run.data?.created_at ?? 0) && r.status === 'completed')?.run_id;
  const previous = useQuery({ queryKey: ['pipeline-run', previousId], queryFn: () => scanPipelinesApi.run(previousId as string), enabled: Boolean(previousId) });
  const again = useMutation({
    mutationFn: () => scanPipelinesApi.start(run.data?.pipeline_id as string),
    onSuccess: (next) => { queryClient.invalidateQueries({ queryKey: ['pipeline-runs'] }); onRun(next.run_id); },
  });
  const stop = useMutation({
    mutationFn: () => scanPipelinesApi.cancel(runId),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['pipeline-run', runId] }),
  });

  if (run.isError) return <p role="alert" className="gd-bad">{message(run.error)}</p>;
  if (!run.data) return <p className="gd-muted">{t('Loading…')}</p>;
  const change = previous.data ? compareRuns(previous.data, run.data) : null;
  return (
    <>
      <h2 className="gd-title">{run.data.name}</h2>
      {/* While refreshing fails, the numbers on screen may be old: say so. */}
      {run.failureCount > 0 && run.data.status === 'running' && <p role="alert" className="gd-bad">{t('Connection lost. This status may be out of date.')}</p>}
      {(again.isError || stop.isError) && <p role="alert" className="gd-bad">{message(again.error || stop.error)}</p>}
      <Result
        run={run.data} change={change}
        actions={run.data.status === 'running' ? (
          <button type="button" className="pw-btn" data-tone="danger" disabled={stop.isPending} onClick={() => stop.mutate()}><Square aria-hidden /> {t('Stop')}</button>
        ) : (
          <button type="button" className="pw-btn" data-tone="primary" disabled={again.isPending} onClick={() => again.mutate()}><RotateCcw aria-hidden /> {t('Check again')}</button>
        )}
      />
    </>
  );
}

function Result({ run, actions, change }: { run: PipelineRun; actions?: React.ReactNode; change?: ReturnType<typeof compareRuns> }) {
  const { t } = useI18n();
  const [open, setOpen] = useState<Finding | null>(null);
  const [showAll, setShowAll] = useState(false);
  const reading = readRun(run);
  const Icon = OUTCOME_ICONS[reading.outcome];
  const findings = findingsOf(run);
  const counts = countsOf(run);
  const missing = missingChecks(run);
  const report = Object.values(run.nodes).find((n) => n.type === 'report')?.detail.markdown;
  const shown = showAll ? findings : findings.slice(0, 5);

  const serious = (counts.critical ?? 0) + (counts.high ?? 0);

  return (
    <>
      <Journey run={run} />
      <section className="gd-verdict" data-outcome={reading.outcome} aria-live="polite">
        <span className="gd-verdict-icon"><Icon aria-hidden className={reading.outcome === 'running' ? 'animate-spin' : undefined} /></span>
        <div className="min-w-0 flex-1">
          <h3>{t(reading.headline)}</h3>
          <p>{reading.outcome === 'blocked'
            ? t('{n} serious problems break your release rule. Start with the first one below.', { n: serious })
            : t(reading.explanation)}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {report && <button type="button" className="pw-btn" onClick={() => download(`report-${run.run_id}.md`, report, 'text/markdown')}><Download aria-hidden /> {t('Report')}</button>}
          {actions}
        </div>
      </section>

      {change && (
        <section className="gd-compare">
          <div data-kind="fixed"><strong>{change.fixed}</strong><span>{t('no longer found')}</span></div>
          <div data-kind="added"><strong>{change.added}</strong><span>{t('new since last time')}</span></div>
          <div><strong>{change.remaining}</strong><span>{t('still open')}</span></div>
        </section>
      )}

      {missing.length > 0 && run.status !== 'running' && (
        <section className="gd-card" data-tone="warn">
          <h3><AlertTriangle aria-hidden /> {t('What could not be checked')}</h3>
          <ul>{missing.map((m) => <li key={m}>{m}</li>)}</ul>
        </section>
      )}

      {findings.length > 0 && (
        <section className="gd-card">
          <h3>{t('What to fix, most serious first')}</h3>
          <div className="gd-sevs">
            {SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => <span key={s} className="pw-count" data-sev={s}>{counts[s]} {t(s)}</span>)}
          </div>
          {shown.map((f, i) => (
            <button key={`${f.scanner}-${f.rule}-${f.location}-${f.line}-${i}`} type="button" className="gd-row" onClick={() => setOpen(f)}>
              <span className="pw-count gd-sev" data-sev={f.severity}>{t(f.severity)}</span>
              <span className="gd-row-title">{f.title}<small>{t(CHECK_NAMES[f.scanner] ?? f.scanner)} · {f.location}{f.line ? `, ${t('line')} ${f.line}` : ''}</small></span>
              <span className="pw-link">{t('How to fix')}</span>
            </button>
          ))}
          {findings.length > 5 && <button type="button" className="pw-btn mt-3" onClick={() => setShowAll((v) => !v)}>{showAll ? t('Show fewer') : t('Show all {n}', { n: findings.length })}</button>}
        </section>
      )}

      {open && <Drawer finding={open} run={run} onClose={() => setOpen(null)} />}
    </>
  );
}

function Drawer({ finding, run, onClose }: { finding: Finding; run: PipelineRun; onClose: () => void }) {
  const { t } = useI18n();
  const advice = adviceFor(finding.scanner);
  const source = Object.values(run.nodes).find((n) => n.type === finding.scanner);
  const record = source?.detail.scan_id ?? source?.detail.scan_ids?.[0];
  const href = record ? recordHref(finding.scanner, record) : null;
  return (
    <div className="gd-shade" onClick={onClose}>
      <aside className="gd-drawer" role="dialog" aria-modal="true" aria-label={finding.title} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => { if (e.key === 'Escape') onClose(); }}>
        <button type="button" autoFocus className="pw-btn gd-close" data-icon="true" aria-label="Close" onClick={onClose}><X aria-hidden /></button>
        <span className="pw-count" data-sev={finding.severity}>{t(finding.severity)}</span>
        <h3>{finding.title}</h3>
        <h4>{t('What it means')}</h4>
        <p>{t(advice.means)}</p>
        <h4>{t('Where it is')}</h4>
        <p className="gd-code">{finding.location}{finding.line ? `:${finding.line}` : ''}{finding.subject ? `\n${finding.subject}` : ''}</p>
        <h4>{t('How to fix it')}</h4>
        <ol>{advice.fix.map((step) => <li key={step}>{t(step)}</li>)}</ol>
        <h4>{t('Technical details')}</h4>
        <p className="gd-muted">{t('Found by {check} · rule {rule}', { check: t(CHECK_NAMES[finding.scanner] ?? finding.scanner), rule: finding.rule })}{finding.tier === 'needs_review' ? ` · ${t('not yet confirmed, a person should review it')}` : ''}</p>
        {href && <Link href={href} className="pw-link">{t('Open the full scan record')}</Link>}
      </aside>
    </div>
  );
}
