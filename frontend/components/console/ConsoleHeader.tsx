'use client';

import { ReactNode } from 'react';
import { LucideIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

interface ConsoleHeaderProps {
  title: string;
  /** Breadcrumb trail shown above the title, e.g. ["Dashboards", "Scans"]. */
  crumbs?: string[];
  subtitle?: ReactNode;
  icon?: LucideIcon;
  /** Right-aligned controls (buttons, segmented toggles, time range). */
  actions?: ReactNode;
  /** Small status pills rendered under the title. */
  pills?: ReactNode;
  className?: string;
}

/**
 * The shared page masthead: breadcrumbs, an accent-barred title with optional
 * icon, a subtitle, status pills, and a slot for right-aligned actions. Gives
 * every console page the same command-center header rhythm.
 */
export function ConsoleHeader({
  title,
  crumbs,
  subtitle,
  icon: Icon,
  actions,
  pills,
  className,
}: ConsoleHeaderProps) {
  return (
    <div className={cn('console-header', className)}>
      <div className="console-header-main">
        {crumbs && crumbs.length > 0 && (
          <nav className="console-crumbs" aria-label="Breadcrumb">
            {crumbs.map((crumb, i) => (
              <span key={`${crumb}-${i}`} className="console-crumb">
                {crumb}
                {i < crumbs.length - 1 && <span className="console-crumb-sep">/</span>}
              </span>
            ))}
          </nav>
        )}
        <div className="console-title-row">
          <span className="console-title-rail" aria-hidden />
          {Icon && <Icon className="console-title-icon" aria-hidden />}
          <h1 className="console-title">{title}</h1>
        </div>
        {subtitle && <p className="console-subtitle">{subtitle}</p>}
        {pills && <div className="console-pills">{pills}</div>}
      </div>
      {actions && <div className="console-header-actions">{actions}</div>}
    </div>
  );
}
