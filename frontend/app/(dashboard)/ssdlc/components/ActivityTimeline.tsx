'use client';

import { useMemo } from 'react';
import { Activity } from 'lucide-react';
import { Panel } from '@/components/console';
import type { SSDLCWorkspace } from '@/lib/api/ssdlc';
import { SEVERITY_COLOR, formatTime, humanize, timeAgo } from './helpers';

type Entry = { key: string; at: number; color: string; text: string };

/** Audit trail merged from evidence and findings, newest first. */
export function ActivityTimeline({ ws }: { ws: SSDLCWorkspace }) {
  const entries = useMemo<Entry[]>(() => {
    const ev: Entry[] = (ws.evidence ?? []).map((e, i) => ({
      key: `e-${e.evidence_id ?? i}`,
      at: e.created_at ?? 0,
      color: e.status === 'passed' ? 'var(--green)' : e.status === 'failed' ? 'var(--red)' : 'var(--amber)',
      text: `${humanize(e.control_id)} ${e.status}${e.evidence_type ? ` via ${humanize(e.evidence_type.replace(/-/g, '_'))}` : ''}`,
    }));
    const fi: Entry[] = (ws.findings ?? []).map((f) => ({
      key: `f-${f.finding_id}`,
      at: f.updated_at ?? f.created_at ?? 0,
      color: SEVERITY_COLOR[f.severity] ?? 'var(--muted)',
      text: `${f.severity} finding ${f.status === 'closed' ? 'closed' : 'open'}: ${f.title}`,
    }));
    return [...ev, ...fi].filter((x) => x.at).sort((a, b) => b.at - a.at).slice(0, 25);
  }, [ws.evidence, ws.findings]);

  return (
    <Panel title="Activity" icon={Activity} subtitle="Latest evidence and finding changes">
      {entries.length ? (
        <ol className="space-y-2">
          {entries.map((e) => (
            <li key={e.key} className="flex items-start gap-3 text-sm">
              <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full" style={{ background: e.color }} aria-hidden />
              <span className="min-w-0 flex-1 text-text-secondary">{e.text}</span>
              <time className="shrink-0 text-xs text-text-secondary/70" title={formatTime(e.at)}>{timeAgo(e.at)}</time>
            </li>
          ))}
        </ol>
      ) : (
        <p className="text-sm text-text-secondary">No activity yet. Evidence and findings will appear here.</p>
      )}
    </Panel>
  );
}
