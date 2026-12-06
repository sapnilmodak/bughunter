'use client';

import { cn } from '@/lib/utils';
import { motion } from 'framer-motion';
import { ReactNode } from 'react';

interface GlassCardProps {
  children: ReactNode;
  className?: string;
  hover?: boolean;
  glow?: boolean;
  padding?: 'none' | 'sm' | 'md' | 'lg';
  onClick?: () => void;
}

const paddingClasses = {
  none: '',
  sm: 'p-4',
  md: 'p-5',
  lg: 'p-7',
};

export function GlassCard({
  children,
  className,
  hover = false,
  glow: _glow = false,
  padding = 'md',
  onClick,
}: GlassCardProps) {
  const baseClasses = cn(
    'glass rounded-xl',
    paddingClasses[padding],
    hover && 'glass-hover cursor-pointer',
    className
  );

  const Component = onClick ? motion.div : 'div';
  const props = onClick
    ? {
        onClick,
        whileTap: { scale: 0.995 },
        transition: { duration: 0.12 },
      }
    : {};

  return (
    <Component className={baseClasses} {...props}>
      {children}
    </Component>
  );
}

