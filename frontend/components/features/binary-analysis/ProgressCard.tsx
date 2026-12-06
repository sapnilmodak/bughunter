'use client';

import { Card, StatusDot } from '@/components/features/analysis-kit';
import { Activity } from 'lucide-react';

interface ProgressCardProps {
  percentage: number;
  message: string;
  status: string;
  stage?: string;
  statistics?: {
    functions_count?: number;
    vulnerabilities_count?: number;
    instructions_count?: number;
    rop_gadgets_count?: number;
    cfg_nodes?: number;
    cfg_edges?: number;
  };
}

const STAT_LABELS: Array<[keyof NonNullable<ProgressCardProps['statistics']>, string]> = [
  ['functions_count', 'Functions'],
  ['vulnerabilities_count', 'Vulnerabilities'],
  ['instructions_count', 'Instructions'],
  ['rop_gadgets_count', 'ROP gadgets'],
  ['cfg_nodes', 'CFG nodes'],
  ['cfg_edges', 'CFG edges'],
];

export function ProgressCard({ percentage, message, status, stage, statistics }: ProgressCardProps) {
  const pct = Math.min(100, Math.max(0, Math.round(percentage || 0)));
  return (
    <Card
      title="Analysis progress"
      icon={Activity}
      sub={stage && stage !== 'unknown' ? `Stage: ${stage.replace(/_/g, ' ')}` : undefined}
      aside={<StatusDot status={status} />}
    >
      <div className="an-stack" style={{ gap: 12 }}>
        <div className="an-progress" data-st={status}>
          <div className="tz-meter">
            <i style={{ width: `${pct}%` }} />
          </div>
          <b>{pct}%</b>
        </div>
        <p style={{ margin: 0, fontSize: 13.5 }}>{message}</p>
        {statistics && status === 'running' && (
          <div className="tz-grid-stats">
            {STAT_LABELS.filter(([k]) => statistics[k] !== undefined).map(([k, label]) => (
              <div className="tz-mini" key={k}>
                <span>{label}</span>
                <b>{Number(statistics[k]).toLocaleString()}</b>
              </div>
            ))}
          </div>
        )}
      </div>
    </Card>
  );
}
