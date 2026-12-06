'use client';

import { ConsoleHeader } from '@/components/console';
import { Fragment, useEffect, useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { notificationsApi } from '@/lib/api/notifications';
import { NeonButton } from '@/components/ui/NeonButton';
import { Bell, CheckCheck, CheckCircle2, XCircle, Settings, AlertTriangle, RefreshCw, Check } from 'lucide-react';
import { EmptyBlock, RelTime, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, dayLabel } from '../_ops/ops';
import { Switch } from '../_ops/ops';
import { AlertRulesPanel, AlertsPanel, TestEmailButton } from '@/components/features/notifications/Alerts';
import { errorText } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';

const PREF_ROWS = [
  { key: 'scan_complete', label: 'Scan Complete', hint: 'Notify when scans complete' },
  { key: 'high_severity', label: 'High Severity Findings', hint: 'Notify on critical/high findings' },
  { key: 'scan_failed', label: 'Scan Failed', hint: 'Notify when scans fail' },
  { key: 'email_enabled', label: 'Email Notifications', hint: 'Enable email alerts' },
] as const;

function typeMeta(type: string) {
  switch (type) {
    case 'scan.complete':
      return { Icon: CheckCircle2, tone: 'green' };
    case 'scan.failed':
      return { Icon: XCircle, tone: 'red' };
    case 'finding.created':
      return { Icon: AlertTriangle, tone: 'amber' };
    default:
      return { Icon: Bell, tone: 'accent' };
  }
}

export default function NotificationsPage() {
  const [showPreferences, setShowPreferences] = useState(false);
  const [filter, setFilter] = useState<'all' | 'unread'>('unread');
  const [view, setView] = useState<'inbox' | 'alerts' | 'rules'>('inbox');
  const [selected, setSelected] = useState<string[]>([]);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);

  const markSelectedMutation = useMutation({
    mutationFn: (ids: string[]) => notificationsApi.markManyRead(ids),
    onSuccess: (res) => {
      addToast(
        res.failed_count ? `Marked ${res.marked_count} read, ${res.failed_count} failed` : `Marked ${res.marked_count} read`,
        res.failed_count ? 'warning' : 'success'
      );
      setSelected([]);
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notifications-unread-count'] });
    },
    onError: (e) => addToast(errorText(e, 'Could not mark as read'), 'error'),
  });

  const { data: notifications, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['notifications', filter],
    queryFn: () => notificationsApi.list({ limit: 100, unread_only: filter === 'unread' }),
    refetchInterval: 5000, // Auto-refresh every 5 seconds
  });

  const { data: unreadCount } = useQuery({
    queryKey: ['notifications-unread-count'],
    queryFn: () => notificationsApi.getUnreadCount(),
    refetchInterval: 5000,
  });

  const { data: preferences } = useQuery({
    queryKey: ['notification-preferences'],
    queryFn: () => notificationsApi.getPreferences(),
  });

  const markReadMutation = useMutation({
    mutationFn: (id: string) => notificationsApi.markRead(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notifications-unread-count'] });
    },
  });

  const markAllReadMutation = useMutation({
    mutationFn: () => notificationsApi.markAllRead(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notifications'] });
      queryClient.invalidateQueries({ queryKey: ['notifications-unread-count'] });
    },
  });

  const updatePreferencesMutation = useMutation({
    mutationFn: (prefs: any) => notificationsApi.updatePreferences(prefs),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['notification-preferences'] });
      setShowPreferences(false);
    },
  });

  const [localPreferences, setLocalPreferences] = useState(preferences || {
    scan_complete: true,
    high_severity: true,
    scan_failed: true,
    email_enabled: true,
  });

  // Reflect saved server preferences once they load.
  useEffect(() => {
    if (preferences) setLocalPreferences(preferences);
  }, [preferences]);

  const list = notifications || [];
  const groups = useMemo(() => {
    const map = new Map<string, typeof list>();
    for (const n of list) {
      const k = dayLabel(n.created_at);
      map.set(k, [...(map.get(k) || []), n]);
    }
    return Array.from(map.entries());
  }, [list]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Notifications']}
        title="Notifications"
        icon={Bell}
        subtitle={`Real-time alerts · ${unreadCount?.count || 0} unread`}
        actions={
          <>
            <TestEmailButton />
            <NeonButton variant="secondary" onClick={() => setShowPreferences(true)}>
              <Settings className="w-4 h-4 mr-2" />
              Preferences
            </NeonButton>
            {notifications && notifications.length > 0 && (
              <NeonButton
                variant="secondary"
                onClick={() => markAllReadMutation.mutate()}
                isLoading={markAllReadMutation.isPending}
              >
                <CheckCircle2 className="w-4 h-4 mr-2" />
                Mark All Read
              </NeonButton>
            )}
          </>
        }
      />

      <div className="tz-tabs ops-tabs-pad" role="tablist" aria-label="Notification section">
        {([['inbox', 'Inbox'], ['alerts', 'Alerts'], ['rules', 'Alert rules']] as const).map(([key, label]) => (
          <button key={key} type="button" role="tab" className="tz-tab" aria-selected={view === key} onClick={() => setView(key)}>
            {label}
          </button>
        ))}
      </div>

      {view === 'alerts' && <AlertsPanel />}
      {view === 'rules' && <AlertRulesPanel />}

      {view === 'inbox' && (
      <section className="tz-card" aria-label="Inbox">
        <div className="tz-tabs ops-tabs-pad" role="tablist" aria-label="Notification filter">
          <button type="button" role="tab" className="tz-tab" aria-selected={filter === 'unread'} onClick={() => setFilter('unread')}>
            Unread <span className="tz-n">{unreadCount?.count || 0}</span>
          </button>
          <button type="button" role="tab" className="tz-tab" aria-selected={filter === 'all'} onClick={() => setFilter('all')}>
            All {filter === 'all' && <span className="tz-n">{list.length}</span>}
          </button>
        </div>

        {selected.length > 0 && (
          <div className="tz-toolbar">
            <span>{selected.length} selected</span>
            <button type="button" className="tz-btn" data-tone="primary" disabled={markSelectedMutation.isPending} onClick={() => markSelectedMutation.mutate(selected)}>
              <CheckCheck /> Mark selected read
            </button>
            <button type="button" className="tz-btn" onClick={() => setSelected([])}>Clear</button>
          </div>
        )}

        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load notifications" text={errorText(error, 'The API did not respond. Retrying automatically.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : isLoading ? (
          <div style={{ padding: 16, display: 'grid', gap: 16 }} aria-busy aria-label="Loading notifications">
            {Array.from({ length: 5 }).map((_, i) => (
              <div key={i} style={{ display: 'grid', gridTemplateColumns: '32px 1fr', gap: 12 }}>
                <span className="tz-skel" style={{ width: 28, height: 28, borderRadius: 8 }} />
                <div style={{ display: 'grid', gap: 8 }}>
                  <span className="tz-skel" style={{ width: '40%' }} />
                  <span className="tz-skel" style={{ width: '75%' }} />
                </div>
              </div>
            ))}
          </div>
        ) : list.length === 0 ? (
          <EmptyBlock icon={Check} title="No Notifications" text={filter === 'unread' ? "You're all caught up!" : 'Alerts for scans and findings will appear here.'} />
        ) : (
          <div className="tz-scroll" style={{ maxHeight: 'min(72vh, 820px)' }}>
            {groups.map(([label, items]) => (
              <Fragment key={label}>
                <div className="ops-group-label">{label}</div>
                <ul className="ops-inbox">
                  {items.map((notification) => {
                    const { Icon, tone } = typeMeta(notification.type);
                    return (
                      <li
                        key={notification.notification_id}
                        className="ops-inbox-row"
                        data-unread={!notification.read}
                        onClick={() => {
                          if (!notification.read) {
                            markReadMutation.mutate(notification.notification_id);
                          }
                        }}
                      >
                        <span className="ops-unread" aria-label={notification.read ? undefined : 'Unread'} />
                        <span className="ops-fileico" data-tone={tone}>
                          <Icon />
                        </span>
                        <div style={{ minWidth: 0 }}>
                          <h3 className="ops-inbox-title">{notification.title}</h3>
                          <p className="ops-inbox-msg">{notification.message}</p>
                        </div>
                        <div className="ops-inbox-meta">
                          <RelTime value={notification.created_at} seconds />
                          <span className="tz-group">
                            <Tag>{notification.type}</Tag>
                            {!notification.read && (
                              <input
                                type="checkbox"
                                aria-label={`Select ${notification.title}`}
                                checked={selected.includes(notification.notification_id)}
                                onClick={(e) => e.stopPropagation()}
                                onChange={(e) =>
                                  setSelected((ids) =>
                                    e.target.checked
                                      ? [...ids, notification.notification_id]
                                      : ids.filter((id) => id !== notification.notification_id)
                                  )
                                }
                              />
                            )}
                            {!notification.read && (
                              <button
                                type="button"
                                className="tz-icon-btn"
                                aria-label="Mark as read"
                                title="Mark as read"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  markReadMutation.mutate(notification.notification_id);
                                }}
                              >
                                <CheckCheck />
                              </button>
                            )}
                          </span>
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
      )}

      <Drawer
        open={showPreferences}
        onClose={() => setShowPreferences(false)}
        title="Notification Preferences"
        sub="Choose which events notify you."
        width={440}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={() => setShowPreferences(false)}>
              Cancel
            </button>
            <button
              type="button"
              className="tz-btn"
              data-tone="primary"
              disabled={updatePreferencesMutation.isPending || !preferences}
              onClick={() => updatePreferencesMutation.mutate(localPreferences)}
            >
              {updatePreferencesMutation.isPending ? 'Saving...' : 'Save Preferences'}
            </button>
          </>
        }
      >
        {preferences ? (
          <div>
            {PREF_ROWS.map((row) => (
              <div key={row.key} className="ops-setting">
                <div>
                  <b>{row.label}</b>
                  <small>{row.hint}</small>
                </div>
                <Switch
                  label={row.label}
                  checked={Boolean(localPreferences[row.key])}
                  onChange={() => setLocalPreferences({ ...localPreferences, [row.key]: !localPreferences[row.key] })}
                />
              </div>
            ))}
          </div>
        ) : (
          <div style={{ display: 'grid', gap: 14 }} aria-busy>
            {PREF_ROWS.map((r) => (
              <span key={r.key} className="tz-skel" style={{ height: 34, width: '100%' }} />
            ))}
          </div>
        )}
      </Drawer>
    </div>
  );
}
