import type { LucideIcon } from 'lucide-react';
import { Panel } from './Panel';

export interface RibbonStep {
  label: string;
  hint: string;
  icon?: LucideIcon;
}

/**
 * Hero for pages that are a form or a control surface rather than a list: shows the path the work takes (what you give, what the
 * platform does with it, where the result lands) as a lit ribbon. It carries no data of its own, so it never shows a made-up number.
 */
export function StepRibbon({ steps, title = 'How this works' }: { steps: RibbonStep[]; title?: string }) {
  return (
    <Panel tone="accent" title={title}>
      <ol data-testid="step-ribbon" className="relative grid gap-4" style={{ gridTemplateColumns: `repeat(${steps.length}, minmax(0, 1fr))` }}>
        <span aria-hidden className="pointer-events-none absolute left-[8%] right-[8%] top-[18px] hidden h-px md:block" style={{ background: 'linear-gradient(90deg, transparent, var(--accent), var(--blue), transparent)', opacity: 0.55 }} />
        {steps.map((s, i) => {
          const Icon = s.icon;
          return (
            <li key={s.label} className="relative flex flex-col items-center gap-1.5 text-center">
              <span className="relative z-10 grid h-9 w-9 place-items-center rounded-full border border-[var(--accent)] bg-[var(--surface)] text-sm font-semibold text-[var(--accent)] shadow-[0_0_14px_rgb(var(--c-accent,45_212_191)/0.35)]">
                {Icon ? <Icon className="h-4 w-4" aria-hidden /> : i + 1}
              </span>
              <span className="text-sm font-medium text-text-primary">{s.label}</span>
              <span className="max-w-[220px] text-xs text-text-secondary">{s.hint}</span>
            </li>
          );
        })}
      </ol>
    </Panel>
  );
}
