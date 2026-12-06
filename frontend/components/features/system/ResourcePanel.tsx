'use client';

import { useQuery } from '@tanstack/react-query';
import { Cpu } from 'lucide-react';
import { systemApi } from '@/lib/api/system';
import { ErrorBlock, Panel, Tag } from '@/components/admin/AdminKit';

const TONE = { healthy: 'green', warning: 'amber', critical: 'red', exhausted: 'red' } as const;
const gb = (mb: number) => `${(mb / 1024).toFixed(1)} GB`;

export function ResourcePanel() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['system-resources'],
    queryFn: () => systemApi.getResources(),
    refetchInterval: 15000,
    retry: false,
  });

  if (isError) return <ErrorBlock title="Could not load system resources" error={(error as { message?: string })?.message} onRetry={() => refetch()} />;

  const cells: Array<[string, string, string]> = data
    ? [
        ['Memory', `${data.memory.percent}%`, `${gb(data.memory.used_mb)} of ${gb(data.memory.total_mb)} used, ${gb(data.memory.available_mb)} available`],
        ['CPU', `${data.cpu.percent}%`, 'Sampled over 0.1 s'],
        ['API process memory', `${data.process.memory_mb.toFixed(0)} MB`, `${data.process.memory_percent}% of memory`],
        ['API process CPU', `${data.process.cpu_percent}%`, 'Can exceed 100% on several cores'],
      ]
    : [];

  return (
    <Panel
      title={<><Cpu aria-hidden /> System resources</>}
      sub={
        data
          ? `Warning at ${data.thresholds.memory_warning_percent}% memory or ${data.thresholds.cpu_warning_percent}% CPU; critical at ${data.thresholds.memory_critical_percent}% / ${data.thresholds.cpu_critical_percent}%. Host-wide figures as the API runtime sees them; container limits are not reflected.`
          : isLoading ? 'Sampling...' : undefined
      }
      aside={data ? <Tag tone={TONE[data.state]}>{data.state}</Tag> : undefined}
      flush
    >
      <div className="tz-strip" style={{ border: 0, borderRadius: 0 }}>
        {data
          ? cells.map(([label, value, sub]) => (
              <div key={label} className="tz-strip-cell">
                <div className="tz-strip-label">{label}</div>
                <div className="tz-strip-value">{value}</div>
                <div className="tz-strip-sub">{sub}</div>
              </div>
            ))
          : <div className="tz-strip-cell"><span className="tz-skel" style={{ width: '60%' }} /></div>}
      </div>
    </Panel>
  );
}
