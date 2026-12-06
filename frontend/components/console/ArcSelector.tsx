'use client';

import { ReactNode } from 'react';
import { cn } from '@/lib/utils';

export interface ArcItem {
  id: string;
  label: string;
  value: string | number;
  icon?: ReactNode;
  /** Colour of the marker when no icon is given (match the wheel segment). */
  color?: string;
}

interface ArcSelectorProps {
  items: ArcItem[];
  selected: string;
  onSelect: (id: string) => void;
  className?: string;
  ariaLabel?: string;
}

/**
 * Left-hand category rail drawn along a shallow arc ("All assets / Applications / Devices ..."). The selected
 * entry glows; the curve is only a visual cue: items are ordinary buttons in a list.
 */
export function ArcSelector({ items, selected, onSelect, className, ariaLabel = 'Categories' }: ArcSelectorProps) {
  const n = Math.max(1, items.length - 1);
  return (
    <ul className={cn('cc-arc', className)} aria-label={ariaLabel}>
      {items.map((it, i) => {
        const t = (i / n) * 2 - 1; // -1 .. 1
        const offset = Math.round((1 - Math.sqrt(Math.max(0, 1 - t * t))) * 46);
        const active = it.id === selected;
        return (
          <li key={it.id} style={{ marginLeft: offset }}>
            <button type="button" aria-pressed={active} className={cn('cc-arc-item', active && 'cc-arc-item-on')} onClick={() => onSelect(it.id)}>
              <span className="cc-arc-text">
                <span className="cc-arc-label">{it.label}</span>
                <span className="cc-arc-value">{it.value}</span>
              </span>
              <span className="cc-arc-dot" aria-hidden>{it.icon ?? <span className="cc-arc-pip" style={{ background: it.color || 'var(--accent)' }} />}</span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
