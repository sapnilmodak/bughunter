'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { webhooksApi, AVAILABLE_EVENTS, Webhook, WebhookCreate } from '@/lib/api/webhooks';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Webhook as WebhookIcon, Plus, Trash2, Edit, Eye, Send } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { errorText, withoutBlankSecret } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Avatar, Banner, Btn, Cell, ConfirmDialog, Dot, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Rel, RowMenu,
  SearchBox, Strip, SwitchRow, TableFoot, Tag, usePending,
} from '@/components/admin/AdminKit';

const webhookSchema = z.object({
  url: z.string().url('Invalid URL'),
  events: z.array(z.string()).min(1, 'Select at least one event'),
  secret: z.string().optional(),
  active: z.boolean().default(true),
});

type WebhookForm = z.infer<typeof webhookSchema>;
type Filter = 'all' | 'active' | 'failing' | 'inactive';

export default function WebhooksPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingWebhook, setEditingWebhook] = useState<Webhook | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [testNote, setTestNote] = useState<{ tone: 'green' | 'red'; text: string } | null>(null);
  const del = usePending<Webhook>();
  const probe = usePending<Webhook>();
  const [viewing, setViewing] = useState<string | null>(null);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);

  const { data: webhooks, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['webhooks'],
    queryFn: () => webhooksApi.list(),
    refetchInterval: 10000, // Auto-refresh every 10 seconds
  });

  const createMutation = useMutation({
    mutationFn: (data: WebhookCreate) => webhooksApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      closeDrawer();
    },
    onError: (e) => addToast(errorText(e, 'Could not create the webhook'), 'error'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<WebhookCreate> }) =>
      webhooksApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
      closeDrawer();
    },
    onError: (e) => addToast(errorText(e, 'Could not update the webhook'), 'error'),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => webhooksApi.delete(id),
    onError: (e) => addToast(errorText(e, 'Could not delete the webhook'), 'error'),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['webhooks'] });
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) => webhooksApi.test(id),
    onSuccess: (res) => setTestNote({ tone: res?.success === false ? 'red' : 'green', text: res?.message || (res?.success === false ? 'Test delivery failed' : 'Test delivery sent') }),
    onError: (err) => setTestNote({ tone: 'red', text: errorText(err, 'Test delivery failed') }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['webhooks'] }),
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
    reset,
  } = useForm<z.input<typeof webhookSchema>, unknown, WebhookForm>({
    resolver: zodResolver(webhookSchema),
    defaultValues: {
      url: '',
      events: [],
      secret: '',
      active: true,
    },
  });

  const selectedEvents = watch('events') || [];

  const toggleEvent = (event: string) => {
    const current = selectedEvents;
    if (current.includes(event)) {
      setValue('events', current.filter((e) => e !== event));
    } else {
      setValue('events', [...current, event]);
    }
  };

  const onSubmit = (data: WebhookForm) => {
    if (editingWebhook) {
      updateMutation.mutate({ id: editingWebhook.webhook_id, data: withoutBlankSecret(data) });
    } else {
      createMutation.mutate(withoutBlankSecret(data));
    }
  };

  function closeDrawer() {
    setShowCreateModal(false);
    setEditingWebhook(null);
    reset();
  }

  const startEdit = (webhook: Webhook) => {
    setEditingWebhook(webhook);
    setValue('url', webhook.url);
    setValue('events', webhook.events);
    setValue('secret', '');
    setValue('active', webhook.active);
    setShowCreateModal(true);
  };

  const rows = webhooks ?? [];
  const stateOf = (w: Webhook): Filter => (!w.active ? 'inactive' : w.failure_count > 0 ? 'failing' : 'active');
  const stats = useMemo(
    () => ({
      active: rows.filter((w) => stateOf(w) === 'active').length,
      failing: rows.filter((w) => stateOf(w) === 'failing').length,
      inactive: rows.filter((w) => stateOf(w) === 'inactive').length,
      events: new Set(rows.flatMap((w) => w.events || [])).size,
      failures: rows.reduce((n, w) => n + (w.failure_count || 0), 0),
    }),
    [rows],
  );
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(
      (w) =>
        (filter === 'all' || stateOf(w) === filter) &&
        (!q || w.url.toLowerCase().includes(q) || (w.events || []).some((e) => e.toLowerCase().includes(q))),
    );
  }, [rows, query, filter]);

  const active = watch('active');
  const hostOf = (url: string) => {
    try {
      return new URL(url).hostname;
    } catch {
      return url;
    }
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Webhooks']}
        title="Webhooks"
        icon={WebhookIcon}
        subtitle={`Event Integrations · ${webhooks?.length || 0} configured`}
        actions={
          <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
            Create Webhook
          </Btn>
        }
      />

      <Banner tone="amber">
        Delivered today: scan.complete, scan.failed and finding.created (one batch per scan), plus the test action. The other event
        types can be selected but are not sent yet. A webhook receives scans owned by its creator; an administrator&apos;s webhook receives all scans.
      </Banner>

      {testNote && (
        <Banner tone={testNote.tone} onDismiss={() => setTestNote(null)}>
          {testNote.text}
        </Banner>
      )}

      {isLoading ? (
        <LoadingBlock cells={4} rows={5} cols={6} />
      ) : isError ? (
        <ErrorBlock title="Could not load webhooks" error={errorText(error)} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={WebhookIcon} title="No webhooks" text="Create webhooks to receive real-time events.">
            <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
              Create Your First Webhook
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Endpoints">{rows.length}</Cell>
            <Cell label="Healthy" sub={`${stats.inactive} disabled`}>{stats.active}</Cell>
            <Cell label="Failing" sub={`${stats.failures} failed deliveries`}>{stats.failing}</Cell>
            <Cell label="Event types" sub="Distinct subscriptions">{stats.events}</Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search by URL or event" />
              <FilterChips<Filter>
                label="Health"
                value={filter}
                onChange={setFilter}
                options={[
                  { key: 'all', label: 'All', count: rows.length },
                  { key: 'active', label: 'Healthy', count: stats.active },
                  { key: 'failing', label: 'Failing', count: stats.failing },
                  { key: 'inactive', label: 'Disabled', count: stats.inactive },
                ]}
              />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '960px' }}>
                <thead>
                  <tr>
                    <th>Endpoint</th>
                    <th>Status</th>
                    <th>Events</th>
                    <th>Last delivery</th>
                    <th>Created</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((webhook) => {
                    const st = stateOf(webhook);
                    const events = webhook.events || [];
                    return (
                      <tr key={webhook.webhook_id} className="tz-row" onClick={() => setViewing(webhook.webhook_id)}>
                        <td>
                          <div className="adm-ident">
                            <Avatar name={hostOf(webhook.url)} square icon={WebhookIcon} />
                            <div>
                              <span className="tz-cell-title" style={{ maxWidth: 340 }} title={webhook.url}>{webhook.url}</span>
                              <span className="tz-cell-sub tz-mono">{webhook.webhook_id}</span>
                            </div>
                          </div>
                        </td>
                        <td>
                          <Dot tone={st === 'active' ? 'green' : st === 'failing' ? 'red' : 'neutral'}>
                            {st === 'active' ? 'Active' : st === 'failing' ? `${webhook.failure_count} failures` : 'Inactive'}
                          </Dot>
                        </td>
                        <td>
                          <div className="adm-tags" style={{ maxWidth: 300 }}>
                            {events.slice(0, 2).map((event) => (
                              <Tag key={event} tone="accent">{event}</Tag>
                            ))}
                            {events.length > 2 && <Tag title={events.slice(2).join(', ')}>+{events.length - 2}</Tag>}
                          </div>
                        </td>
                        <td><Rel value={webhook.last_triggered} never="No deliveries" /></td>
                        <td><Rel value={webhook.created_at} /></td>
                        <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                          <RowMenu
                            label={`Actions for ${webhook.url}`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setViewing(webhook.webhook_id) },
                              { label: 'Send test event', icon: Send, onClick: () => probe.ask(webhook), disabled: testMutation.isPending },
                              { label: 'Edit webhook', icon: Edit, onClick: () => startEdit(webhook) },
                              { label: 'Delete webhook', icon: Trash2, tone: 'danger', onClick: () => del.ask(webhook) },
                            ]}
                          />
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={6}>
                        <EmptyBlock icon={WebhookIcon} title="No matching webhooks" text="Adjust the search or filter." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="webhooks" />
          </div>
        </>
      )}

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        width={520}
        title={editingWebhook ? 'Edit Webhook' : 'Create Webhook'}
        subtitle={editingWebhook ? editingWebhook.webhook_id : 'Deliver platform events to an HTTPS endpoint.'}
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="webhook-form" tone="primary" loading={createMutation.isPending || updateMutation.isPending}>
              {editingWebhook ? 'Update' : 'Create'} Webhook
            </Btn>
          </>
        }
      >
        <form id="webhook-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="Webhook URL" error={errors.url?.message} required>
            <input {...register('url')} type="url" placeholder="https://your-endpoint.example/webhook (HTTPS recommended)" autoComplete="off" />
          </Field>

          <div className="adm-field">
            <span className="adm-label">
              Events <i aria-hidden>*</i>
              <span style={{ float: 'right', fontWeight: 400 }} className="tz-muted">{selectedEvents.length} selected</span>
            </span>
            <div className="adm-checklist">
              {AVAILABLE_EVENTS.map((event) => (
                <label key={event} className="adm-check">
                  <input type="checkbox" checked={selectedEvents.includes(event)} onChange={() => toggleEvent(event)} />
                  <span title={event}>{event}</span>
                </label>
              ))}
            </div>
            {errors.events && <span className="adm-err">{errors.events.message}</span>}
          </div>

          <Field label="Secret (Optional)" hint={editingWebhook ? 'Leave blank to keep the current secret. The stored value is never shown.' : 'Used to sign each delivery so your endpoint can verify it.'}>
            <input {...register('secret')} type="password" placeholder="Webhook secret for signature verification" autoComplete="new-password" />
          </Field>

          <SwitchRow title="Active" help="Enable this webhook" checked={Boolean(active)} onChange={(v) => setValue('active', v)} />
        </form>
      </Drawer>

      <RecordDrawer
        id={viewing}
        queryKey="webhooks"
        fetcher={() => webhooksApi.get(viewing!)}
        title="Webhook"
        onClose={() => setViewing(null)}
        rows={(w) => [
          { label: 'Webhook ID', value: w.webhook_id, mono: true },
          { label: 'URL', value: w.url, mono: true },
          { label: 'State', value: w.active ? 'Active' : 'Disabled' },
          { label: 'Events', value: w.events.join(', ') || 'None' },
          { label: 'Failures', value: w.failure_count },
          { label: 'Last delivery', value: w.last_triggered ? when(w.last_triggered) : 'No successful delivery' },
          { label: 'Created', value: when(w.created_at) },
          { label: 'Updated', value: when(w.updated_at) },
        ]}
        actions={(w) => (
          <>
            <Btn icon={Send} onClick={() => probe.ask(w)}>Test</Btn>
            <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(w); }}>Edit</Btn>
          </>
        )}
      />
      <ConfirmDialog
        open={Boolean(probe.pending)}
        tone="primary"
        title="Send test event"
        confirmLabel="Send"
        onCancel={probe.clear}
        onConfirm={() => {
          if (probe.pending) testMutation.mutate(probe.pending.webhook_id);
          probe.clear();
        }}
      >
        Send a test request to <b>{probe.pending?.url}</b>? Five failed deliveries disable a webhook.
      </ConfirmDialog>
      <ConfirmDialog
        open={Boolean(del.pending)}
        title="Delete webhook"
        confirmLabel="Delete webhook"
        busy={deleteMutation.isPending}
        onCancel={del.clear}
        onConfirm={() => {
          if (del.pending) deleteMutation.mutate(del.pending.webhook_id, { onSettled: del.clear });
        }}
      >
        Delete the webhook for <b>{del.pending?.url}</b>? Events will stop being delivered to it.
      </ConfirmDialog>
    </div>
  );
}
