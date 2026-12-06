'use client';

import { cn } from '@/lib/utils';

export interface RailTab {
  id: string;
  label: string;
  /** Small count/badge after the label. */
  badge?: string | number;
}

interface TabRailProps {
  tabs: RailTab[];
  active: string;
  onChange: (id: string) => void;
  ariaLabel: string;
  className?: string;
}

/** Section navigation for a command-center page: a scrollable rail of pills with a glowing active state. */
export function TabRail({ tabs, active, onChange, ariaLabel, className }: TabRailProps) {
  return (
    <nav aria-label={ariaLabel} className={cn('cc-rail', className)}>
      {tabs.map((t) => (
        <button key={t.id} type="button" onClick={() => onChange(t.id)} aria-current={active === t.id ? 'page' : undefined} className={cn('cc-rail-tab', active === t.id && 'cc-rail-tab-on')}>
          {t.label}
          {t.badge !== undefined && <span className="cc-rail-badge">{t.badge}</span>}
        </button>
      ))}
    </nav>
  );
}
