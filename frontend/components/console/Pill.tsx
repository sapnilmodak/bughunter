'use client';

import { ReactNode } from 'react';
import { cn } from '@/lib/utils';

interface PillProps {
  children: ReactNode;
  tone?: 'default' | 'live' | 'accent' | 'warn';
  dot?: boolean;
  className?: string;
}

/** Small status pill rendered under headers or inside panel asides. */
export function Pill({ children, tone = 'default', dot = false, className }: PillProps) {
  return (
    <span className={cn('console-pill', tone !== 'default' && tone, className)}>
      {dot && <span className="dot" aria-hidden />}
      {children}
    </span>
  );
}
