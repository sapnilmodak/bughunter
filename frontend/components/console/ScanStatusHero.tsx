'use client';

import { Activity, AlertTriangle, CheckCircle2, Layers } from 'lucide-react';
import { Panel } from './Panel';
import { RadialWheel, type WheelSegment } from './RadialWheel';
import { StatTile } from './StatTile';

interface ScanLike {
  status?: string | null;
}

const STATUS_COLOR: Record<string, string> = {
  completed: 'var(--green)',
  running: 'var(--accent)',
  pending: 'var(--blue)',
  queued: 'var(--blue)',
  failed: 'var(--red)',
  cancelled: 'var(--muted)',
};

/**
 * Command-center strip shared by the scanner list pages (SAST, SCA, secrets, container, CSPM, mobile): a status wheel plus
 * four tiles, all computed from the scan list the page already loaded. Renders nothing for an empty list.
 */
export function ScanStatusHero({ scans, label = 'scans' }: { scans: ScanLike[]; label?: string }) {
  if (!scans.length) return null;
  const counts: Record<string, number> = {};
  for (const s of scans) counts[s.status || 'unknown'] = (counts[s.status || 'unknown'] ?? 0) + 1;
  const segments: WheelSegment[] = Object.entries(counts).map(([k, v]) => ({ id: k, label: k, value: v, color: STATUS_COLOR[k] ?? 'var(--violet)' }));
  const done = counts.completed ?? 0;
  const running = (counts.running ?? 0) + (counts.pending ?? 0) + (counts.queued ?? 0);
  const failed = counts.failed ?? 0;
  return (
    <Panel tone="accent" title={`Scan activity`} icon={Activity} aside={<span>{scans.length} {label}</span>}>
      <div className="grid grid-cols-1 items-center gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
        <RadialWheel segments={segments} centerValue={scans.length} centerLabel={label} height={280} />
        <div className="grid grid-cols-2 gap-3">
          <StatTile label="Total" value={scans.length} icon={Layers} tone="accent" />
          <StatTile label="Completed" value={done} icon={CheckCircle2} tone="green" hint={`${Math.round((done / scans.length) * 100)}% of all`} />
          <StatTile label="In progress" value={running} icon={Activity} tone="blue" hint={running ? 'running or queued' : 'idle'} />
          <StatTile label="Failed" value={failed} icon={AlertTriangle} tone={failed ? 'red' : 'green'} hint={failed ? 'needs attention' : 'none'} />
        </div>
      </div>
    </Panel>
  );
}
