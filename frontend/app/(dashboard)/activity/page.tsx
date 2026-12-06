'use client';

import { ConsoleHeader } from '@/components/console';
import { Fragment, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { activityApi, Activity } from '@/lib/api/activity';
import { Activity as ActivityIcon, AlertTriangle, Bug, Cog, Radar, RefreshCw, User } from 'lucide-react';
import { CodeBlock, EmptyBlock, RelTime, StripCell, Tag, pretty } from '@/components/features/scans/TriageKit';
import { Avatar, Chip, SearchBox, dayLabel } from '../_ops/ops';
import { UserActivityDrawer } from '@/components/features/activity/UserActivityDrawer';
import { useAuthStore } from '@/lib/store/authStore';
import { errorText } from '@/lib/findings/workflow';
import { isPlatformAdmin } from '@/lib/admin/areaLogic';

const TYPE_META: Record<string, { icon: React.ComponentType<{ className?: string }>; tone: string }> = {
  scan: { icon: Radar, tone: 'accent' },
  finding: { icon: Bug, tone: 'amber' },
  user: { icon: User, tone: 'blue' },
  system: { icon: Cog, tone: 'muted' },
};

export default function ActivityPage() {
  const [filters, setFilters] = useState<{
    type?: string;
    entity_type?: string;
    user_id?: string;
  }>({});
  const [limit] = useState(100);
  const [q, setQ] = useState('');
  const [open, setOpen] = useState<string | null>(null);
  const me = useAuthStore((s) => s.user);
  const [viewUser, setViewUser] = useState<{ id: string; name: string } | null>(null);

  const { data: activities, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['activity', filters, limit],
    queryFn: () => activityApi.list({ ...filters, limit }),
  });

  const all: Activity[] = activities || [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((a) => `${a.action} ${a.username || ''} ${a.entity_id || ''} ${a.entity_type || ''}`.toLowerCase().includes(needle));
  }, [all, q]);

  const groups = useMemo(() => {
    const map = new Map<string, Activity[]>();
    for (const a of rows) {
      const k = dayLabel(a.created_at);
      map.set(k, [...(map.get(k) || []), a]);
    }
    return Array.from(map.entries());
  }, [rows]);

  const users = new Set(all.map((a) => a.username).filter(Boolean)).size;
  const hasFilter = Boolean(filters.type || filters.entity_type || q);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Activity Feed']} title="Activity Feed" icon={ActivityIcon} subtitle={isPlatformAdmin(me) ? 'View system activity and user actions' : 'Your own activity. Only administrators see other users.'} />

      <div className="tz-strip" aria-label="Activity summary">
        <StripCell label="Events" sub="Loaded (most recent 100)">{isLoading || isError ? '-' : all.length}</StripCell>
        <StripCell label="People" sub="Distinct users in view">{isLoading || isError ? '-' : users}</StripCell>
        {['scan', 'finding'].map((t) => (
          <StripCell key={t} label={t === 'scan' ? 'Scan events' : 'Finding events'} sub="In view">
            {isLoading || isError ? '-' : all.filter((a) => a.type === t).length}
          </StripCell>
        ))}
      </div>

      <section className="tz-card" aria-label="Activity">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search action, user or entity..." label="Search activity" />
          <span className="tz-group" role="group" aria-label="Event type">
            <span className="tz-group-label">Type</span>
            <Chip active={!filters.type} onClick={() => setFilters({ ...filters, type: undefined })}>All</Chip>
            {['scan', 'finding', 'user', 'system'].map((t) => (
              <Chip key={t} active={filters.type === t} onClick={() => setFilters({ ...filters, type: filters.type === t ? undefined : t })}>
                {t[0].toUpperCase() + t.slice(1)}
              </Chip>
            ))}
          </span>
          <select
            aria-label="Entity"
            value={filters.entity_type || ''}
            onChange={(e) => setFilters({ ...filters, entity_type: e.target.value || undefined })}
            style={{ height: 30, width: 'auto', fontSize: 12.5 }}
          >
            <option value="">All Entities</option>
            <option value="scan">Scan</option>
            <option value="finding">Finding</option>
            <option value="user">User</option>
          </select>
          <span className="tz-spacer" />
          {me?.user_id && (
            <button type="button" className="tz-btn" onClick={() => setViewUser({ id: me.user_id, name: me.username })}>
              <User /> My activity
            </button>
          )}
          {hasFilter && (
            <button type="button" className="tz-btn" onClick={() => { setFilters({}); setQ(''); }}>
              Reset
            </button>
          )}
        </div>

        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load activity" text={errorText(error)}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : isLoading ? (
          <div style={{ padding: 16, display: 'grid', gap: 14 }} aria-busy aria-label="Loading activity">
            {Array.from({ length: 7 }).map((_, i) => (
              <div key={i} style={{ display: 'grid', gridTemplateColumns: '32px 1fr', gap: 12, alignItems: 'center' }}>
                <span className="tz-skel" style={{ width: 26, height: 26, borderRadius: '50%' }} />
                <span className="tz-skel" style={{ width: `${45 + ((i * 17) % 40)}%` }} />
              </div>
            ))}
          </div>
        ) : rows.length === 0 ? (
          <EmptyBlock icon={ActivityIcon} title="No activity found" text={hasFilter ? 'Nothing matches these filters.' : 'System and user actions will be listed here as they happen.'} />
        ) : (
          <div className="tz-scroll" style={{ maxHeight: 'min(72vh, 820px)' }}>
            {groups.map(([label, items]) => (
              <Fragment key={label}>
                <div className="ops-group-label">{label}</div>
                <ul className="ops-inbox">
                  {items.map((activity) => {
                    const meta = TYPE_META[activity.type] || { icon: ActivityIcon, tone: 'muted' };
                    const hasMeta = activity.metadata && Object.keys(activity.metadata).length > 0;
                    const isOpen = open === activity.activity_id;
                    return (
                      <li key={activity.activity_id} className="ops-inbox-row" style={{ gridTemplateColumns: '32px minmax(0, 1fr) auto', cursor: hasMeta ? 'pointer' : 'default' }}
                        onClick={() => hasMeta && setOpen(isOpen ? null : activity.activity_id)}>
                        <Avatar name={activity.username || activity.type} size="lg" />
                        <div style={{ minWidth: 0 }}>
                          <p className="ops-inbox-title">
                            {activity.action}
                            <span style={{ marginLeft: 8, display: 'inline-flex', gap: 5, verticalAlign: 'middle' }}>
                              <Tag tone={meta.tone === 'accent' ? 'accent' : meta.tone === 'amber' ? 'amber' : meta.tone === 'blue' ? 'blue' : undefined}>
                                <meta.icon />{activity.type}
                              </Tag>
                              {activity.entity_type && <Tag>{activity.entity_type}</Tag>}
                            </span>
                          </p>
                          <p className="ops-inbox-msg">
                            {activity.user_id ? (
                              <button
                                type="button"
                                title="View this user's activity"
                                style={{ background: 'none', border: 0, padding: 0, color: 'var(--accent)', cursor: 'pointer', font: 'inherit' }}
                                onClick={(event) => {
                                  event.stopPropagation();
                                  setViewUser({ id: activity.user_id!, name: activity.username || activity.user_id! });
                                }}
                              >
                                {activity.username || activity.user_id}
                              </button>
                            ) : (
                              'system'
                            )}
                            {activity.entity_id && <> &middot; <span className="tz-mono">{String(activity.entity_id).slice(0, 24)}</span></>}
                          </p>
                          {isOpen && hasMeta && (
                            <div style={{ marginTop: 10 }}>
                              <CodeBlock title="Metadata" code={pretty(activity.metadata)} maxHeight={200} />
                            </div>
                          )}
                        </div>
                        <div className="ops-inbox-meta">
                          <RelTime value={activity.created_at} seconds />
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </Fragment>
            ))}
          </div>
        )}
      </section>

      <UserActivityDrawer user={viewUser} onClose={() => setViewUser(null)} />
    </div>
  );
}
