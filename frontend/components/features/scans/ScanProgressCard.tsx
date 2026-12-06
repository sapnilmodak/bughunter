'use client';

import './triage.css';
import { Activity, CheckCircle2, XCircle, Pause, Search, Shield, Wrench, FileText } from 'lucide-react';
import { renderText } from '@/lib/utils/formatters';
import { StatusDot } from './TriageKit';

interface ScanProgressCardProps {
  percentage: number;
  message: string;
  status: string;
  phase?: string;
  statistics?: {
    endpoints_discovered?: number;
    tests_executed?: number;
    endpoints_completed?: number;
    total_endpoints?: number;
    findings_count?: number;
    pocs_generated?: number;
    total_tests?: number;
    failed_tests?: number;
  };
}

const PHASE_ICON: Record<string, typeof Search> = {
  discovery: Search,
  attack: Shield,
  detection: Shield,
  exploitation: Wrench,
  reporting: FileText,
};

/** Live progress panel shown while a scan is running or paused. */
export function ScanProgressCard({ percentage, message, status, phase, statistics }: ScanProgressCardProps) {
  const StatusIcon = status === 'completed' ? CheckCircle2 : status === 'failed' ? XCircle : status === 'paused' ? Pause : Activity;
  const PhaseIcon = (phase && PHASE_ICON[phase]) || Activity;
  const color = status === 'completed' ? 'var(--green)' : status === 'failed' ? 'var(--red)' : status === 'paused' ? 'var(--amber)' : 'var(--accent)';
  const pct = Math.min(100, Math.max(0, Math.round(percentage)));

  const stats: Array<[string, string]> = [];
  if (statistics) {
    const s = statistics;
    if (s.endpoints_discovered !== undefined) stats.push(['Endpoints', renderText(s.endpoints_discovered)]);
    if (s.tests_executed !== undefined)
      stats.push(['Tests executed', `${renderText(s.tests_executed)}${s.total_tests ? ` / ${renderText(s.total_tests)}` : ''}`]);
    if (s.endpoints_completed !== undefined)
      stats.push(['Endpoints done', `${renderText(s.endpoints_completed)}${s.total_endpoints ? ` / ${renderText(s.total_endpoints)}` : ''}`]);
    if (s.findings_count !== undefined) stats.push(['Findings', renderText(s.findings_count)]);
    if (s.pocs_generated !== undefined) stats.push(['PoCs generated', renderText(s.pocs_generated)]);
    if (s.failed_tests) stats.push(['Failed tests', renderText(s.failed_tests)]);
  }

  return (
    <section className="tz-card" aria-live="polite" aria-label="Scan progress">
      <div className="tz-card-body" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <StatusIcon style={{ width: 16, height: 16, color }} aria-hidden />
          <StatusDot status={status} />
          {phase && phase !== 'pending' && phase !== 'completed' && (
            <span className="tz-tag" data-tone="accent" style={{ gap: 5 }}>
              <PhaseIcon style={{ width: 11, height: 11 }} aria-hidden />
              <span style={{ textTransform: 'capitalize' }}>{phase}</span>
            </span>
          )}
          <span className="tz-spacer" />
          <b style={{ fontSize: 15, fontVariantNumeric: 'tabular-nums' }}>{pct}%</b>
        </div>
        <div className="tz-meter" style={{ ['--st' as string]: color, height: 6 }} role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <i style={{ width: `${pct}%` }} />
        </div>
        <p className="tz-mono tz-ellipsis" style={{ margin: 0, color: 'rgb(var(--c-text-2))' }} title={renderText(message)}>
          {renderText(message)}
        </p>
        {stats.length > 0 && status === 'running' && (
          <div className="tz-grid-stats">
            {stats.map(([label, value]) => (
              <div key={label} className="tz-mini">
                <span>{label}</span>
                <b>{value}</b>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
