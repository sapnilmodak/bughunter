'use client';

import { motion } from 'framer-motion';
import { Target } from 'lucide-react';
import { renderText } from '@/lib/utils/formatters';

interface EndpointRiskItem {
  id: string;
  label: string;
  count: number;
  severity?: 'critical' | 'high' | 'medium' | 'low';
}

interface EndpointRiskBarsProps {
  items: EndpointRiskItem[];
  height?: number;
}

const SEVERITY_CLASS: Record<string, string> = {
  critical: 'bg-critical',
  high: 'bg-high',
  medium: 'bg-medium',
  low: 'bg-low',
};

/**
 * 2D replacement for the old Three.js NetworkGraph3D — a ranked bar list
 * reads faster than a force-directed graph for "which endpoint is riskiest".
 */
export function EndpointRiskBars({ items, height = 320 }: EndpointRiskBarsProps) {
  if (items.length === 0) {
    return (
      <div className="flex items-center justify-center text-text-secondary" style={{ height }}>
        <div className="text-center">
          <Target className="mx-auto mb-2 h-8 w-8 opacity-40" aria-hidden />
          <p>No endpoints scanned yet</p>
        </div>
      </div>
    );
  }

  const max = Math.max(...items.map((i) => i.count), 1);

  return (
    <div className="space-y-3 overflow-y-auto scrollbar-custom pr-1" style={{ height }}>
      {items.map((item, i) => (
        <motion.div
          key={item.id}
          initial={{ opacity: 0, x: -12 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ delay: i * 0.05 }}
        >
          <div className="mb-1 flex items-center justify-between gap-2 text-sm">
            <span className="truncate text-text-primary" title={renderText(item.label)}>
              {renderText(item.label)}
            </span>
            <span className="shrink-0 text-text-muted">{renderText(item.count, '0')}</span>
          </div>
          <div className="h-2 w-full overflow-hidden rounded-full bg-veil/5">
            <motion.div
              initial={{ width: 0 }}
              animate={{ width: `${(item.count / max) * 100}%` }}
              transition={{ duration: 0.6, ease: 'easeOut' }}
              className={`h-full rounded-full ${SEVERITY_CLASS[item.severity || 'medium']}`}
            />
          </div>
        </motion.div>
      ))}
    </div>
  );
}
