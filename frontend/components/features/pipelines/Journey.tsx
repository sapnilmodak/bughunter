'use client';

import { CheckCircle2, CircleDashed, Loader2, ShieldAlert, ShieldCheck, ShieldQuestion, XCircle } from 'lucide-react';
import type { PipelineRun } from '@/lib/api/scan-pipelines';
import { CHECK_NAMES, countsOf, readRun } from '@/lib/pipelines/guided';
import { useI18n } from '@/lib/pipelines/i18n';
import { DottedLink, GOAL_LOGOS, LogoRow } from './Brand';
import { NodeIcon, SEVERITY_ORDER, toneOf } from './StageNode';

/** Steps that prepare or decide; everything else in a run is a check. */
const NOT_CHECKS = ['git_source', 'verify', 'gate', 'report'];

/** A ring split by severity. The same numbers are written next to it. */
export function SeverityRing({ counts, total }: { counts: Record<string, number>; total: number }) {
  const radius = 42;
  const length = 2 * Math.PI * radius;
  let used = 0;
  return (
    <svg className="gd-ring" viewBox="0 0 100 100" aria-hidden>
      <circle cx="50" cy="50" r={radius} className="gd-ring-base" />
      {total > 0 && SEVERITY_ORDER.filter((s) => counts[s] > 0).map((s) => {
        const size = (counts[s] / total) * length;
        const offset = used;
        used += size;
        return <circle key={s} cx="50" cy="50" r={radius} data-sev={s} strokeDasharray={`${size} ${length - size}`} strokeDashoffset={-offset} />;
      })}
      <text x="50" y="58" textAnchor="middle">{total}</text>
    </svg>
  );
}

interface Props {
  /** Before a run: what was chosen. */
  goal?: string;
  target?: string;
  checks?: string[];
  /** During and after a run. */
  run?: PipelineRun;
}

/** The whole check on one line: what goes in, what is checked, what comes out. */
export function Journey({ goal, target, checks, run }: Props) {
  const { t } = useI18n();
  const steps = run
    ? Object.values(run.nodes).filter((n) => !NOT_CHECKS.includes(n.type)).map((n) => ({ type: n.type, status: n.status as string }))
    : (checks ?? []).map((type) => ({ type, status: 'pending' }));
  const running = run?.status === 'running';
  const all = run ? Object.values(run.nodes) : [];
  const done = all.filter((n) => n.status !== 'pending' && n.status !== 'running').length;
  // A guided run is named "goal · target · depth": the target is what the person gave.
  const given = run ? run.name.split(' · ')[1] ?? run.name : target || '…';
  const counts = run ? countsOf(run) : {};
  const total = SEVERITY_ORDER.reduce((sum, s) => sum + (counts[s] ?? 0), 0);
  const outcome = run ? readRun(run).outcome : null;
  const OutcomeIcon = outcome === 'safe' ? ShieldCheck : outcome === 'blocked' ? ShieldAlert : ShieldQuestion;

  return (
    <section className="gd-journey" data-running={running} aria-label={`${t('You give')} → ${t('We check')} → ${t('You get')}`}>
      <div className="gd-stop" data-tone="violet">
        <span className="gd-stop-num">1</span>
        <h3>{t('You give')}</h3>
        <span className="gd-stop-icon"><NodeIcon type="git_source" /></span>
        <p className="gd-stop-main">{given}</p>
        <LogoRow names={goal ? GOAL_LOGOS[goal] : undefined} />
      </div>
      <DottedLink />
      <div className="gd-stop" data-tone="teal">
        <span className="gd-stop-num">2</span>
        <h3>{t('We check')}</h3>
        {running && (
          <div className="w-full">
            <div className="gd-meter" role="progressbar" aria-valuemin={0} aria-valuemax={all.length} aria-valuenow={done}><span style={{ width: `${all.length ? (100 * done) / all.length : 0}%` }} /></div>
            <p className="gd-muted">{t('Progress · {done} of {total} steps', { done, total: all.length })}</p>
          </div>
        )}
        <ul className="gd-stop-checks">
          {steps.map((s, i) => (
            <li key={`${s.type}-${i}`} data-status={s.status} data-tone={toneOf(s.type)}>
              <span className="gd-stop-checkicon"><NodeIcon type={s.type} /></span>
              <span className="flex-1">{t(CHECK_NAMES[s.type] ?? s.type)}</span>
              {s.status === 'completed' ? <CheckCircle2 aria-label={t('done')} />
                : s.status === 'running' ? <Loader2 className="animate-spin" aria-label={t('running')} />
                  : s.status === 'failed' ? <XCircle aria-label={t('failed')} />
                    : <CircleDashed aria-label={t('waiting')} />}
            </li>
          ))}
        </ul>
      </div>
      <DottedLink />
      <div className="gd-stop" data-tone="green" data-outcome={outcome ?? undefined}>
        <span className="gd-stop-num">3</span>
        <h3>{t('You get')}</h3>
        {!run ? (
          <>
            <span className="gd-stop-icon"><NodeIcon type="report" /></span>
            <p className="gd-stop-main">{t('Your answer appears here')}</p>
          </>
        ) : running ? (
          <>
            <span className="gd-stop-icon"><Loader2 className="animate-spin" aria-hidden /></span>
            <p className="gd-stop-main">{t('Checking now')}</p>
          </>
        ) : (
          <>
            {total > 0 ? <SeverityRing counts={counts} total={total} /> : <span className="gd-stop-icon"><OutcomeIcon aria-hidden /></span>}
            <p className="gd-stop-main">
              {total > 0 ? t('{n} problems to look at', { n: total })
                : outcome === 'safe' ? t('No problems found in what was checked') : t(readRun(run).headline)}
            </p>
          </>
        )}
      </div>
    </section>
  );
}
