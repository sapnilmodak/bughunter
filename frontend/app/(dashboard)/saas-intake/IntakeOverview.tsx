'use client';

import { AlertOctagon, AlertTriangle, CheckCircle2, Circle, Info, Radar } from 'lucide-react';
import { CONSOLE_COLOR, Panel, Pill, RadialGauge } from '@/components/console';
import type { SaaSIntake, SaaSIntakeCreate } from '@/lib/api/saas-intake';
import { attackSurface, scopeFlags, type FlagLevel } from '@/lib/saas-intake/insights';
import { AttackSurfaceMap } from './AttackSurfaceMap';

const FLAG_STYLE: Record<FlagLevel, { icon: typeof Info; cls: string; label: string }> = {
  critical: { icon: AlertOctagon, cls: 'border-error/40 bg-error/10 text-error', label: 'Critical' },
  warning: { icon: AlertTriangle, cls: 'border-warning/40 bg-warning/10 text-warning', label: 'Review' },
  info: { icon: Info, cls: 'border-glass-border bg-glass-surface text-text-secondary', label: 'Note' },
};

const humanize = (key: string) => key.replace(/_/g, ' ');

/**
 * At-a-glance engagement health: how ready the intake is, what a reviewer should
 * look at before testing starts (derived live from the form, including unsaved
 * edits), and the attack surface being put in scope.
 */
export function IntakeOverview({ form, saved }: { form: SaaSIntakeCreate; saved: SaaSIntake | null }) {
  const flags = scopeFlags(form);
  const groups = attackSurface(form);
  const readiness = saved?.readiness;
  const percent = readiness?.completion_percent ?? 0;
  const checks = Object.entries(readiness?.checks ?? {});
  const critical = flags.filter((f) => f.level === 'critical').length;
  const ready = !!readiness?.ready_for_authenticated_recon;

  return (
    <Panel
      title="Engagement overview"
      icon={Radar}
      subtitle="Readiness, scope review and attack surface; updates as you edit"
      tone={critical ? 'red' : ready ? 'green' : 'default'}
      aside={
        <div className="flex gap-2">
          <Pill tone={ready ? 'live' : 'warn'} dot>{ready ? 'Ready for authenticated recon' : saved ? 'Not ready' : 'Unsaved'}</Pill>
          {critical > 0 && <Pill tone="warn">{critical} critical flag{critical === 1 ? '' : 's'}</Pill>}
        </div>
      }
    >
      <div className="grid gap-6 xl:grid-cols-[auto_1fr]">
        <div className="flex flex-col items-center gap-4">
          <RadialGauge
            size={170}
            thickness={16}
            centerValue={`${percent}%`}
            centerLabel="intake complete"
            segments={[
              { label: 'Complete', value: percent, color: ready ? CONSOLE_COLOR.green : CONSOLE_COLOR.accent },
              { label: 'Remaining', value: 100 - percent, color: CONSOLE_COLOR.muted },
            ]}
          />
          {checks.length > 0 ? (
            <ul className="w-full space-y-1" aria-label="Readiness checks">
              {checks.map(([key, ok]) => (
                <li key={key} className="flex items-center gap-2 text-xs">
                  {ok ? <CheckCircle2 className="h-3.5 w-3.5 text-green-400" aria-label="passed" /> : <Circle className="h-3.5 w-3.5 text-text-muted" aria-label="not met" />}
                  <span className={`capitalize ${ok ? 'text-text-secondary' : 'text-text-primary'}`}>{humanize(key)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-center text-xs text-text-muted">Save the intake to compute readiness checks.</p>
          )}
        </div>

        <div className="min-w-0 space-y-5">
          <div>
            <h3 className="mb-2 text-sm font-medium text-text-primary">Scope review</h3>
            {flags.length === 0 ? (
              <p className="rounded-lg border border-success/30 bg-success/10 px-3 py-2 text-sm text-success">
                No scope or safety concerns found in the current form.
              </p>
            ) : (
              <ul className="space-y-2">
                {flags.map((f) => {
                  const { icon: Icon, cls, label } = FLAG_STYLE[f.level];
                  return (
                    <li key={f.id} className={`flex items-start gap-2 rounded-lg border px-3 py-2 ${cls}`}>
                      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-text-primary">
                          <span className="mr-2 text-xs font-semibold uppercase tracking-wide">{label}</span>{f.title}
                        </p>
                        <p className="text-xs text-text-secondary">{f.detail}</p>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div>
            <h3 className="mb-2 text-sm font-medium text-text-primary">Attack surface</h3>
            <AttackSurfaceMap name={form.name} groups={groups} />
          </div>
        </div>
      </div>
    </Panel>
  );
}
