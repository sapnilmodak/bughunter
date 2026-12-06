'use client';

import { LucideIcon } from 'lucide-react';
import { Fragment } from 'react';
import { cn } from '@/lib/utils';

export interface PipelineStage {
  key: string;
  label: string;
  value: string | number;
  icon?: LucideIcon;
  status?: 'completed' | 'running' | 'pending' | 'failed';
}

interface PipelineFlowProps {
  stages: PipelineStage[];
  className?: string;
}

const STATUS_COLOR: Record<NonNullable<PipelineStage['status']>, string> = {
  completed: 'var(--green)',
  running: 'var(--accent)',
  pending: 'var(--muted)',
  failed: 'var(--red)',
};

/**
 * Horizontal execution pipeline: a row of stage nodes joined by flow
 * connectors, each with an icon, a live count, and a status color. Replaces
 * the heavier 3D control-flow canvas with a legible command-center read-out.
 */
export function PipelineFlow({ stages, className }: PipelineFlowProps) {
  return (
    <div className={cn('console-pipeline', className)}>
      {stages.map((stage, i) => {
        const color = STATUS_COLOR[stage.status || 'pending'];
        const Icon = stage.icon;
        return (
          <Fragment key={stage.key}>
            <div className="console-pipe-node" style={{ ['--pipe' as string]: color }}>
              <div className={cn('console-pipe-ring', stage.status === 'running' && 'is-running')}>
                {Icon ? <Icon className="console-pipe-icon" /> : null}
              </div>
              <div className="console-pipe-value">{stage.value}</div>
              <div className="console-pipe-label">{stage.label}</div>
              {stage.status ? <div className="console-pipe-status">{stage.status}</div> : null}
            </div>
            {i < stages.length - 1 && (
              <div className="console-pipe-link" aria-hidden>
                <span className="console-pipe-dot" />
                <span className="console-pipe-dot" />
                <span className="console-pipe-dot" />
              </div>
            )}
          </Fragment>
        );
      })}
    </div>
  );
}
