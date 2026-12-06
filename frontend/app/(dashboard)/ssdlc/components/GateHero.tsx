'use client';

import { AlertOctagon, ClipboardCheck, FileSearch, ShieldCheck } from 'lucide-react';
import { CONSOLE_COLOR, Panel, Pill, RadialGauge, StatTile } from '@/components/console';
import type { SSDLCReleaseGate, SSDLCWorkspace } from '@/lib/api/ssdlc';
import { SEVERITIES, SEVERITY_COLOR, controlStats, humanize, severityCounts } from './helpers';

/**
 * Top-of-workspace summary: gate verdict, control coverage ring, severity mix and
 * the concrete blockers, so "can we ship?" is answerable without scrolling.
 */
export function GateHero({ ws, gate }: { ws: SSDLCWorkspace; gate?: SSDLCReleaseGate }) {
  const stats = controlStats(ws);
  const sev = severityCounts(ws);
  const openTotal = SEVERITIES.reduce((n, s) => n + sev[s], 0);
  const approved = gate?.decision === 'approved';
  const blockers = [
    ...(gate?.missing_controls ?? []).map((m) => {
      const [phase, control] = m.split(':');
      return `${humanize(control ?? m)} (${humanize(phase ?? '')})`;
    }),
    ...(gate?.blocking_findings?.length ? [`${gate.blocking_findings.length} open critical/high finding(s)`] : []),
  ];

  return (
    <Panel
      tone={!gate ? 'default' : approved ? 'green' : 'red'}
      title={ws.name}
      icon={ShieldCheck}
      subtitle={ws.release_name || 'No release name'}
      aside={
        <Pill tone={approved ? 'live' : 'warn'} dot>
          {gate ? (approved ? 'Release approved' : 'Release blocked') : 'Evaluating gate'}
        </Pill>
      }
    >
      <div className="grid gap-6 lg:grid-cols-[auto_1fr]">
        <div className="flex justify-center">
          <RadialGauge
            size={190}
            thickness={18}
            centerValue={`${ws.risk_summary.coverage_percent}%`}
            centerLabel="control coverage"
            segments={[
              { label: 'Passed', value: stats.passed, color: CONSOLE_COLOR.green },
              { label: 'Failed', value: stats.failed, color: CONSOLE_COLOR.red },
              { label: 'Pending', value: stats.pending, color: CONSOLE_COLOR.amber },
              { label: 'Missing', value: stats.missing, color: CONSOLE_COLOR.muted },
            ]}
          />
        </div>

        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <StatTile label="Controls passed" value={`${stats.passed}/${stats.total}`} icon={ClipboardCheck} tone="green" />
            <StatTile label="Open findings" value={openTotal} icon={FileSearch} tone={openTotal ? 'amber' : 'neutral'} />
            <StatTile label="Critical / High" value={sev.critical + sev.high} icon={AlertOctagon} tone={sev.critical + sev.high ? 'red' : 'neutral'} />
            <StatTile label="Evidence items" value={ws.evidence?.length ?? 0} icon={ShieldCheck} tone="accent" />
          </div>

          <div className="flex flex-wrap gap-2" aria-label="Open findings by severity">
            {SEVERITIES.map((s) => (
              <span
                key={s}
                className="inline-flex items-center gap-2 rounded border border-veil/10 px-2.5 py-1 text-xs text-text-secondary"
              >
                <span className="h-2 w-2 rounded-full" style={{ background: SEVERITY_COLOR[s] }} />
                {s} <b className="text-text-primary">{sev[s]}</b>
              </span>
            ))}
          </div>

          {gate && !approved && (
            <div className="rounded border border-red-500/20 bg-red-500/5 p-3">
              <p className="text-sm font-medium text-red-700 dark:text-red-300">What is blocking this release</p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-text-secondary">
                {blockers.slice(0, 6).map((b) => (
                  <li key={b}>{b}</li>
                ))}
                {blockers.length > 6 && <li>…and {blockers.length - 6} more</li>}
                {gate.approval_reasons?.map((r) => <li key={r}>{r}</li>)}
              </ul>
            </div>
          )}
          {gate?.exception_applied && (
            <p className="text-sm text-amber-700 dark:text-amber-300">Released under a time-boxed risk exception. Review before it expires.</p>
          )}
        </div>
      </div>
    </Panel>
  );
}
