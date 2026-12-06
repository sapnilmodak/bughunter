'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { realtimeApi, SubscriptionCreate } from '@/lib/api/realtime';
import { NeonButton } from '@/components/ui/NeonButton';
import { Radio, Plus, AlertTriangle, RefreshCw, SearchX, Eye, Unplug } from 'lucide-react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { EmptyBlock, RelTime, SkeletonRows, StatusDot, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, Field, RowMenu, SearchBox } from '../_ops/ops';

const subscriptionSchema = z.object({
  channel: z.string().min(1, 'Channel is required'),
  filters: z.record(z.string(), z.any()).optional(),
});

type SubscriptionForm = z.infer<typeof subscriptionSchema>;

const FALLBACK_CHANNELS = ['scans', 'findings', 'system'];

export default function RealtimePage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [q, setQ] = useState('');
  const queryClient = useQueryClient();

  const { data: subscriptionsData, isLoading, isError, refetch } = useQuery({
    queryKey: ['realtime-subscriptions'],
    queryFn: () => realtimeApi.list(),
  });

  const subscriptions = useMemo(() => subscriptionsData?.subscriptions || [], [subscriptionsData]);

  const channelsQuery = useQuery({ queryKey: ['realtime-channels'], queryFn: () => realtimeApi.channels(), staleTime: 5 * 60 * 1000, retry: 0 });
  const channelList = channelsQuery.data?.channels?.length
    ? channelsQuery.data.channels
    : FALLBACK_CHANNELS.map((channel) => ({ channel, description: '', events: [] as string[] }));

  const [detailId, setDetailId] = useState<string | null>(null);
  const detailQuery = useQuery({ queryKey: ['realtime-subscription', detailId], queryFn: () => realtimeApi.get(detailId as string), enabled: Boolean(detailId), retry: 0 });
  const [actionError, setActionError] = useState<string | null>(null);
  const unsubscribeMutation = useMutation({
    mutationFn: (id: string) => realtimeApi.unsubscribe(id),
    onSuccess: () => {
      setActionError(null);
      queryClient.invalidateQueries({ queryKey: ['realtime-subscriptions'] });
    },
    onError: (e: unknown) => setActionError((e as { message?: string })?.message || 'Could not unsubscribe.'),
  });

  const createMutation = useMutation({
    mutationFn: (data: SubscriptionCreate) => realtimeApi.subscribe(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['realtime-subscriptions'] });
      setShowCreateModal(false);
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
    setValue,
    watch,
  } = useForm<SubscriptionForm>({
    resolver: zodResolver(subscriptionSchema),
    defaultValues: {
      channel: '',
    },
  });

  const onSubmit = (data: SubscriptionForm) => {
    createMutation.mutate(data);
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    reset();
  };

  const channelValue = watch('channel');
  const channels = new Set(subscriptions.map((s) => s.channel));
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return subscriptions;
    return subscriptions.filter((s) => `${s.channel} ${JSON.stringify(s.filters || {})}`.toLowerCase().includes(needle));
  }, [subscriptions, q]);
  const filtered = subscriptions.filter((s) => s.filters && Object.keys(s.filters).length > 0).length;

  const openCreate = () => {
    reset();
    setShowCreateModal(true);
  };

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Real-time Subscriptions']} title="Real-time Subscriptions" icon={Radio} subtitle="Manage real-time event subscriptions" actions={<><NeonButton onClick={openCreate}>
          <Plus className="w-4 h-4 mr-2" />
          Subscribe
        </NeonButton></>} />

      <div className="tz-strip" aria-label="Subscription summary">
        <StripCell label="Subscriptions" sub="Registered">{isLoading ? '-' : subscriptions.length}</StripCell>
        <StripCell label="Channels" sub="Distinct">{isLoading ? '-' : channels.size}</StripCell>
        <StripCell label="With filters" sub="Scoped event streams">{isLoading ? '-' : filtered}</StripCell>
      </div>

      {actionError && <div className="tz-note" data-tone="amber" role="alert">{actionError}</div>}

      <section className="tz-card" aria-label="Subscriptions">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search channel or filter..." label="Search subscriptions" />
          <span className="tz-spacer" />
          <button type="button" className="tz-btn" onClick={() => void refetch()}>
            <RefreshCw /> Refresh
          </button>
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load subscriptions" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q ? SearchX : Radio} title={q ? 'No subscriptions match' : 'No subscriptions'} text={q ? 'Try a different channel or filter.' : 'Subscribe to a channel such as scans, findings or system to receive its events.'}>
            {!q && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={openCreate}>
                <Plus /> Subscribe
              </button>
            )}
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Channel</th>
                  <th>Filters</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th className="tz-col-act" aria-label="Actions" />
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={5} cols={4} />
              ) : (
                <tbody>
                  {rows.map((subscription) => {
                    const entries = Object.entries(subscription.filters || {});
                    return (
                      <tr key={subscription.subscription_id}>
                        <td>
                          <span className="ops-ico-cell">
                            <span className="ops-fileico" data-tone="accent"><Radio /></span>
                            <span className="tz-cell-title">{subscription.channel}</span>
                          </span>
                        </td>
                        <td>
                          {entries.length === 0 ? (
                            <span className="tz-muted">No filters</span>
                          ) : (
                            <span className="tz-group" title={JSON.stringify(subscription.filters)}>
                              {entries.slice(0, 3).map(([k, v]) => (
                                <Tag key={k}>{k}={typeof v === 'object' ? JSON.stringify(v) : String(v)}</Tag>
                              ))}
                              {entries.length > 3 && <Tag>+{entries.length - 3}</Tag>}
                            </span>
                          )}
                        </td>
                        <td><StatusDot status="completed" label="Subscribed" /></td>
                        <td><RelTime value={subscription.created_at} seconds /></td>
                        <td className="tz-col-act">
                          <RowMenu
                            label={`Actions for ${subscription.channel}`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setDetailId(subscription.subscription_id) },
                              {
                                label: 'Unsubscribe',
                                icon: Unplug,
                                danger: true,
                                onClick: () => {
                                  if (confirm(`Unsubscribe from "${subscription.channel}"?`)) unsubscribeMutation.mutate(subscription.subscription_id);
                                },
                              },
                            ]}
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title="Create Subscription"
        sub="Register interest in a real-time event channel."
        width={440}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={closeDrawer}>
              Cancel
            </button>
            <button type="submit" form="subscription-form" className="tz-btn" data-tone="primary" disabled={createMutation.isPending}>
              {createMutation.isPending ? 'Subscribing...' : 'Subscribe'}
            </button>
          </>
        }
      >
        <form id="subscription-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Channel" error={errors.channel?.message}>
            <input {...register('channel')} placeholder="e.g., scans, findings, system" />
          </Field>
          <div className="ops-field">
            <span className="ops-label">Common channels</span>
            <div className="tz-group">
              {channelList.map((c) => (
                <button key={c.channel} type="button" className="tz-chip" aria-pressed={channelValue === c.channel} title={c.events.length ? c.events.join(', ') : undefined} onClick={() => setValue('channel', c.channel, { shouldValidate: true })}>
                  {c.channel}
                </button>
              ))}
            </div>
          </div>
        </form>
        {(() => {
          const picked = channelList.find((c) => c.channel === channelValue);
          return picked && (picked.description || picked.events.length) ? (
            <div className="tz-note" style={{ marginTop: 16 }}>
              {picked.description && <p style={{ margin: 0 }}>{picked.description}</p>}
              {picked.events.length > 0 && <p className="tz-mono" style={{ margin: '6px 0 0', fontSize: 12 }}>{picked.events.join('  ')}</p>}
            </div>
          ) : null;
        })()}
      </Drawer>

      <Drawer open={Boolean(detailId)} onClose={() => setDetailId(null)} title="Subscription" sub={detailId ?? undefined} width={440}>
        {detailQuery.isLoading ? (
          <span className="tz-skel" style={{ display: 'block', width: '70%', height: 14 }} aria-hidden />
        ) : detailQuery.isError ? (
          <div className="tz-note" data-tone="amber">Could not load this subscription. It may have been removed.</div>
        ) : detailQuery.data ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div><span className="tz-label">Channel</span><span className="tz-mono">{detailQuery.data.channel}</span></div>
            <div><span className="tz-label">Status</span><StatusDot status={detailQuery.data.active ? 'completed' : 'cancelled'} label={detailQuery.data.active ? 'Active' : 'Inactive'} /></div>
            <div><span className="tz-label">Created</span><RelTime value={detailQuery.data.created_at} seconds /></div>
            <div>
              <span className="tz-label">Filters</span>
              <pre className="tz-mono" style={{ margin: 0, fontSize: 12, whiteSpace: 'pre-wrap' }}>{Object.keys(detailQuery.data.filters || {}).length ? JSON.stringify(detailQuery.data.filters, null, 2) : 'No filters'}</pre>
            </div>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
