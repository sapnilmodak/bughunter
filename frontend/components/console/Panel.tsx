'use client';

import { ReactNode } from 'react';
import { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

interface PanelProps {
  title?: ReactNode;
  icon?: LucideIcon;
  /** Right side of the header: counts, links, controls. */
  aside?: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  /** Visual accent: tints the top hairline and title icon. */
  tone?: 'default' | 'accent' | 'green' | 'red' | 'amber';
}

const TONE_VAR: Record<NonNullable<PanelProps['tone']>, string> = {
  default: 'transparent',
  accent: 'var(--accent)',
  green: 'var(--green)',
  red: 'var(--red)',
  amber: 'var(--amber)',
};

/**
 * Titled surface used for every content block in the console. A thin top
 * accent line, a header row (title + icon + aside), and a body. Replaces the
 * ad-hoc GlassCard + manual header markup repeated across pages.
 */
export function Panel({
  title,
  icon: Icon,
  aside,
  subtitle,
  children,
  className,
  bodyClassName,
  tone = 'default',
}: PanelProps) {
  return (
    <section
      className={cn('console-panel', className)}
      style={{ ['--panel-accent' as string]: TONE_VAR[tone] }}
    >
      {(title || aside) && (
        <header className="console-panel-head">
          <div className="console-panel-title-wrap">
            {Icon && <Icon className="console-panel-icon" aria-hidden />}
            {title && <h2 className="console-panel-title">{title}</h2>}
            {subtitle && <p className="console-panel-subtitle">{subtitle}</p>}
          </div>
          {aside && <div className="console-panel-aside">{aside}</div>}
        </header>
      )}
      <div className={cn('console-panel-body', bodyClassName)}>{children}</div>
    </section>
  );
}
