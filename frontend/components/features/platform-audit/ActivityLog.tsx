'use client';

import { useState } from 'react';
import { GlassCard } from '@/components/ui/GlassCard';
import { AuditEvent, platformAuditApi } from '@/lib/api/platform-audit';
import { Col, Drawer, KV, PagedList } from './shared';

const fmt = (t: number) => new Date(t * 1000).toLocaleString();
const pretty = (d: string) => { try { return JSON.stringify(JSON.parse(d), null, 2); } catch { return d; } };

/** Activity log of the audit module (GET /platform-audit/events): who ran, cancelled, checked, reviewed or reported what. */
export function ActivityLog() {
  const [all, setAll] = useState(false);
  const [sel, setSel] = useState<AuditEvent | null>(null);
  const cols: Col<AuditEvent>[] = [
    { header: 'When', cell: (e) => <span className="text-xs">{fmt(e.created_at)}</span>, exportValue: (e) => e.created_at },
    { header: 'Action', cell: (e) => <code className="text-xs">{e.action}</code>, exportValue: (e) => e.action },
    { header: 'Actor', cell: (e) => e.actor ?? '-', exportValue: (e) => e.actor },
    { header: 'Run', cell: (e) => <code className="text-xs" title={e.run_id ?? ''}>{e.run_id?.slice(0, 8) ?? '-'}</code>, exportValue: (e) => e.run_id },
    { header: 'Detail', cell: (e) => <span className="line-clamp-2 max-w-md break-all text-xs text-text-secondary">{e.detail}</span>, exportValue: (e) => e.detail },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <label className="flex items-center gap-2 text-xs text-text-secondary"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />Show events of every audit (otherwise only the run picked above; when none is picked, all events are shown)</label>
      </GlassCard>
      <PagedList<AuditEvent> key={String(all)} queryKey={['pa', 'events', all]} columns={cols} onSelect={setSel} searchable={false} exportName="platform-audit-events" emptyHint="No activity recorded."
        fetcher={(p) => (all ? platformAuditApi.allEvents(p.limit, p.offset) : platformAuditApi.events({ limit: p.limit, offset: p.offset }))} />
      {sel && (
        <Drawer title={sel.action} onClose={() => setSel(null)}>
          <dl><KV label="When">{fmt(sel.created_at)}</KV><KV label="Actor">{sel.actor ?? '-'}</KV><KV label="Run"><code className="break-all text-xs">{sel.run_id ?? '-'}</code></KV><KV label="Event id"><code className="break-all text-xs">{sel.event_id}</code></KV></dl>
          <pre className="mt-3 max-h-96 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{pretty(sel.detail)}</pre>
        </Drawer>
      )}
    </div>
  );
}
