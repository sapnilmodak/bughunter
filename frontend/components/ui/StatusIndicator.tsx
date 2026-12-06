'use client';

import { cn } from '@/lib/utils';
import { getStatusColor, Status } from '@/lib/utils/colors';
import { motion } from 'framer-motion';

interface StatusIndicatorProps {
  status: Status;
  label?: string;
  size?: 'sm' | 'md' | 'lg';
  pulse?: boolean;
  className?: string;
}

const sizeClasses = {
  sm: 'w-2 h-2',
  md: 'w-3 h-3',
  lg: 'w-4 h-4',
};

export function StatusIndicator({
  status,
  label,
  size = 'md',
  pulse = false,
  className,
}: StatusIndicatorProps) {
  const color = getStatusColor(status);

  return (
    <div className={cn('inline-flex items-center gap-2', className)}>
      <motion.div
        className={cn('rounded-full', sizeClasses[size])}
        style={{ backgroundColor: color }}
        animate={pulse ? {
          scale: [1, 1.2, 1],
          opacity: [1, 0.7, 1],
        } : {}}
        transition={{
          duration: 2,
          repeat: Infinity,
          ease: 'easeInOut',
        }}
      />
      {label && (
        <span className="text-sm text-text-secondary capitalize">{label}</span>
      )}
    </div>
  );
}

