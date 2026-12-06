'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { integrationsApi, INTEGRATION_TYPES, Integration, IntegrationCreate } from '@/lib/api/integrations';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import {
  Plug, Plus, Trash2, Settings2, Zap, Link2, KeyRound, FileClock, Kanban, Hash, Mail, Users, MessageCircle, Webhook, type LucideIcon,
} from 'lucide-react';
import { formatDate } from '@/lib/utils/formatters';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { useUIStore } from '@/lib/store/uiStore';
import {
  Btn, Cell, ConfirmDialog, CopyIconButton, Dot, Drawer, ErrorBlock, Field, LoadingBlock, Panel, Rel, RowMenu,
  SecretReveal, Strip, SwitchRow, Tag, usePending,
} from '@/components/admin/AdminKit';
import { workspacesApi } from '@/lib/api/workspaces';
import { errorText, parseJsonObject } from '@/lib/admin/areaLogic';
import { ConnectorCatalog, IntegrationLogs, JiraIssues, SlackSend } from '@/components/features/integrations/IntegrationOps';

const integrationSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  type: z.string().min(1, 'Type is required'),
  config: z.record(z.string(), z.any()),
  enabled: z.boolean().default(true),
});

type IntegrationForm = z.infer<typeof integrationSchema>;

const INTEGRATION_CONFIGS: Record<string, { fields: Array<{ key: string; label: string; type: string; required?: boolean }> }> = {
  jira: {
    fields: [
      { key: 'url', label: 'JIRA URL', type: 'url', required: true },
      { key: 'username', label: 'Username', type: 'text', required: true },
      { key: 'api_token', label: 'API Token', type: 'password', required: true },
      { key: 'project_key', label: 'Project Key', type: 'text', required: true },
      { key: 'webhook_secret', label: 'Inbound Webhook Secret (blank: generated on create, kept on edit)', type: 'password' },
    ],
  },
  slack: {
    fields: [
      { key: 'webhook_url', label: 'Webhook URL', type: 'url', required: true },
      { key: 'channel', label: 'Channel', type: 'text' },
      { key: 'signing_secret', label: 'Slack Signing Secret (from your Slack app; blank keeps current)', type: 'password' },
    ],
  },
  email: {
    fields: [
      { key: 'smtp_host', label: 'SMTP Host', type: 'text', required: true },
      { key: 'smtp_port', label: 'SMTP Port', type: 'number', required: true },
      { key: 'username', label: 'Username', type: 'text', required: true },
      { key: 'password', label: 'Password', type: 'password', required: true },
      { key: 'to_email', label: 'To Email', type: 'email', required: true },
    ],
  },
  teams: {
    fields: [
      { key: 'webhook_url', label: 'Webhook URL', type: 'url', required: true },
    ],
  },
  discord: {
    fields: [
      { key: 'webhook_url', label: 'Webhook URL', type: 'url', required: true },
    ],
  },
  custom: {
    fields: [
      { key: 'endpoint', label: 'Endpoint URL', type: 'url', required: true },
      { key: 'headers', label: 'Headers (JSON)', type: 'textarea' },
    ],
  },
};

const META: Record<string, { icon: LucideIcon; color: string; label: string; blurb: string }> = {
  jira: { icon: Kanban, color: 'var(--blue)', label: 'Jira', blurb: 'Create and sync issues from findings' },
  slack: { icon: Hash, color: 'var(--amber)', label: 'Slack', blurb: 'Post alerts to a channel' },
  email: { icon: Mail, color: 'var(--accent)', label: 'Email (SMTP)', blurb: 'Send alert digests by email' },
  teams: { icon: Users, color: 'var(--blue)', label: 'Microsoft Teams', blurb: 'Notify a Teams channel' },
  discord: { icon: MessageCircle, color: 'var(--accent)', label: 'Discord', blurb: 'Notify a Discord channel' },
  custom: { icon: Webhook, color: 'var(--green)', label: 'Custom endpoint', blurb: 'POST events to your own URL' },
};
const metaOf = (type: string) => META[type] ?? { icon: Plug, color: 'var(--accent)', label: type, blurb: '' };

export default function IntegrationsPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingIntegration, setEditingIntegration] = useState<Integration | null>(null);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const webhookUrls = integrationsApi.webhookUrls();
  // One-time reveal of a generated/rotated secret, plus setup guidance. Cleared on dismiss.
  const [notice, setNotice] = useState<{ title: string; secret?: string; lines: string[] } | null>(null);
  const del = usePending<Integration>();
  const rotate = usePending<Integration>();
  const probe = usePending<Integration>();
  const [logsFor, setLogsFor] = useState<Integration | null>(null);
  const [rawConfig, setRawConfig] = useState('{}');
  const [rawError, setRawError] = useState('');

  // Integrations belong to a workspace; the API refuses requests without one.
  const [pickedWorkspace, setPickedWorkspace] = useState('');
  const workspacesQuery = useQuery({ queryKey: ['workspaces'], queryFn: () => workspacesApi.list() });
  const workspaces = workspacesQuery.data?.workspaces ?? [];
  const workspaceId = pickedWorkspace || workspaces[0]?.workspace_id || '';

  const { data: integrations, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['integrations', workspaceId],
    queryFn: () => integrationsApi.list(workspaceId),
    enabled: Boolean(workspaceId),
    refetchInterval: 30000,
  });

  const linksQuery = useQuery({
    queryKey: ['integration-links', workspaceId],
    queryFn: () => integrationsApi.listLinks(workspaceId),
    enabled: Boolean(workspaceId),
    refetchInterval: 60000,
  });
  const links = linksQuery.data ?? [];

  const createMutation = useMutation({
    mutationFn: (data: IntegrationCreate) => integrationsApi.create(workspaceId, data),
    onSuccess: (created) => {
      queryClient.invalidateQueries({ queryKey: ['integrations'] });
      closeDrawer();
      addToast('Integration created', 'success');
      if (created.generated_webhook_secret || (created.warnings ?? []).length > 0) {
        setNotice({
          title: `${created.name || 'Integration'}: inbound webhook setup`,
          secret: created.generated_webhook_secret || undefined,
          lines: created.warnings ?? [],
        });
      }
    },
    onError: (err) => addToast(errorText(err, 'Create failed'), 'error'),
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<IntegrationCreate> }) =>
      integrationsApi.update(workspaceId, id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['integrations'] });
      closeDrawer();
      addToast('Integration updated', 'success');
    },
    onError: (err) => addToast(errorText(err, 'Update failed'), 'error'),
  });

  const rotateMutation = useMutation({
    mutationFn: (id: string) => integrationsApi.rotateWebhookSecret(workspaceId, id),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ['integrations'] });
      setNotice({
        title: 'New Jira webhook secret',
        secret: res.webhook_secret,
        lines: [res.usage, 'The previous secret no longer works. Update Jira now.'],
      });
    },
    onError: (err) => addToast(errorText(err, 'Rotate failed'), 'error'),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => integrationsApi.delete(workspaceId, id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['integrations'] });
    },
    onError: (err) => addToast(errorText(err, 'Delete failed'), 'error'),
  });

  const testMutation = useMutation({
    mutationFn: (id: string) => integrationsApi.test(workspaceId, id),
    onSuccess: (result) => {
      addToast(
        result.message || (result.success ? 'Connection OK' : 'Connection failed'),
        result.success ? 'success' : 'error'
      );
      queryClient.invalidateQueries({ queryKey: ['integrations', workspaceId] });
    },
    onError: (err) => addToast(errorText(err, 'Test failed'), 'error'),
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
    reset,
  } = useForm<z.input<typeof integrationSchema>, unknown, IntegrationForm>({
    resolver: zodResolver(integrationSchema),
    defaultValues: {
      name: '',
      type: 'slack',
      config: {},
      enabled: true,
    },
  });

  const selectedType = watch('type');
  const configFields = INTEGRATION_CONFIGS[selectedType]?.fields || [];
  const enabled = watch('enabled');

  const onSubmit = (data: IntegrationForm) => {
    let payload = data;
    if (!INTEGRATION_CONFIGS[data.type]) {
      const parsed = parseJsonObject(rawConfig);
      if ('error' in parsed) {
        setRawError(parsed.error);
        return;
      }
      payload = { ...data, config: parsed.value };
    }
    setRawError('');
    if (editingIntegration) {
      updateMutation.mutate({ id: editingIntegration.integration_id, data: payload });
    } else {
      createMutation.mutate(payload);
    }
  };

  function closeDrawer() {
    setShowCreateModal(false);
    setEditingIntegration(null);
    setRawConfig('{}');
    setRawError('');
    reset();
  }

  // The list carries no config, so load the stored one (secrets arrive masked and a mask keeps the stored value).
  const startEdit = async (integration: Integration) => {
    try {
      const full = await integrationsApi.get(workspaceId, integration.integration_id);
      setEditingIntegration(full);
      reset({ name: full.name, type: full.type, config: full.config || {}, enabled: Boolean(full.enabled) });
      setRawConfig(JSON.stringify(full.config || {}, null, 2));
      setShowCreateModal(true);
    } catch (e) {
      addToast(errorText(e, 'Could not load the integration'), 'error');
    }
  };

  const startAdd = (type?: string) => {
    if (type) setValue('type', type);
    setShowCreateModal(true);
  };

  const rows = integrations ?? [];
  const stats = useMemo(
    () => ({
      enabled: rows.filter((i) => i.enabled).length,
      inbound: rows.filter((i) => i.inbound_ready).length,
      types: new Set(rows.map((i) => i.type)).size,
    }),
    [rows],
  );
  const connectedTypes = new Set(rows.map((i) => i.type));

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Integrations']}
        title="Integrations"
        icon={Plug}
        subtitle={`External services · ${integrations?.length || 0} connected`}
        actions={
          <>
            <select className="adm-sel" aria-label="Workspace" value={workspaceId} onChange={(e) => setPickedWorkspace(e.target.value)} disabled={!workspaces.length}>
              {!workspaces.length && <option value="">No workspace</option>}
              {workspaces.map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
            <Btn tone="primary" icon={Plus} onClick={() => startAdd()} disabled={!workspaceId}>
              Add Integration
            </Btn>
          </>
        }
      />

      {notice && (
        <SecretReveal
          title={notice.title}
          secret={notice.secret}
          note={notice.secret ? 'Shown once. It cannot be retrieved later; rotate to get a new one.' : undefined}
          lines={notice.lines}
          onDismiss={() => setNotice(null)}
          onCopied={() => addToast('Secret copied', 'success')}
        />
      )}

      {workspacesQuery.isLoading || isLoading ? (
        <LoadingBlock cells={4} rows={4} cols={4} />
      ) : workspacesQuery.isError ? (
        <ErrorBlock title="Could not load workspaces" error={errorText(workspacesQuery.error)} onRetry={() => workspacesQuery.refetch()} />
      ) : !workspaceId ? (
        <div className="adm-panel">
          <EmptyBlock icon={Plug} title="No workspace" text="Integrations belong to a workspace. Create one on the Workspaces page, or ask an owner to add you.">
            <a className="tz-btn" href="/workspaces">Open Workspaces</a>
          </EmptyBlock>
        </div>
      ) : isError ? (
        <ErrorBlock title="Could not load integrations" error={errorText(error)} onRetry={() => refetch()} />
      ) : (
        <>
          <Strip>
            <Cell label="Connected">{rows.length}</Cell>
            <Cell label="Enabled" sub={`${rows.length - stats.enabled} disabled`}>{stats.enabled}</Cell>
            <Cell label="Inbound ready" sub="Webhook secret configured">{stats.inbound}</Cell>
            <Cell label="Services" sub={`of ${INTEGRATION_TYPES.length} available`}>{stats.types}</Cell>
          </Strip>

          {rows.length === 0 ? (
            <div className="adm-panel">
              <EmptyBlock icon={Plug} title="No integrations configured" text="Connect Jira or Slack with real credentials. Inbound webhook URLs are shown once you add an integration.">
                <Btn tone="primary" icon={Plus} onClick={() => startAdd()}>
                  Add your first integration
                </Btn>
              </EmptyBlock>
            </div>
          ) : (
            <div className="adm-cards">
              {rows.map((integration) => {
                const meta = metaOf(integration.type);
                const Icon = meta.icon;
                return (
                  <article key={integration.integration_id} className="adm-card">
                    <div className="adm-card-top">
                      <span className="adm-logo" style={{ ['--lg' as string]: meta.color }}><Icon aria-hidden /></span>
                      <div>
                        <h3 title={integration.name}>{integration.name}</h3>
                        <p className="adm-card-sub">{meta.label}</p>
                      </div>
                      <RowMenu
                        label={`Actions for ${integration.name}`}
                        items={[
                          { label: 'Configure', icon: Settings2, onClick: () => startEdit(integration) },
                          { label: 'View logs', icon: FileClock, onClick: () => setLogsFor(integration) },
                          ...(integration.type === 'jira'
                            ? [{ label: integration.inbound_ready ? 'Rotate webhook secret' : 'Generate webhook secret', icon: KeyRound, onClick: () => rotate.ask(integration), disabled: rotateMutation.isPending }]
                            : []),
                          { label: 'Delete', icon: Trash2, tone: 'danger' as const, onClick: () => del.ask(integration) },
                        ]}
                      />
                    </div>
                    <dl className="adm-card-meta">
                      <div>
                        <dt>Status</dt>
                        <dd><Dot tone={integration.enabled ? 'green' : 'neutral'}>{integration.enabled ? 'Enabled' : 'Disabled'}</Dot></dd>
                      </div>
                      <div>
                        <dt>Created</dt>
                        <dd title={formatDate(new Date(integration.created_at * 1000).toISOString(), 'PP')}><Rel value={integration.created_at} /></dd>
                      </div>
                      {integration.inbound_ready != null && (
                        <div>
                          <dt>Inbound webhook</dt>
                          <dd>
                            <Tag tone={integration.inbound_ready ? 'green' : 'amber'}>
                              {integration.inbound_ready ? 'Secret configured' : 'Closed'}
                            </Tag>
                          </dd>
                        </div>
                      )}
                    </dl>
                    {integration.inbound_ready === false && (
                      <p className="tz-cell-sub" style={{ whiteSpace: 'normal' }}>
                        {integration.type === 'slack'
                          ? 'Inbound webhook: closed. Save the Slack Signing Secret (edit)'
                          : 'Inbound webhook: closed. Generate a secret'}
                      </p>
                    )}
                    <div className="adm-card-foot">
                      <Btn icon={Zap} onClick={() => probe.ask(integration)} loading={testMutation.isPending && testMutation.variables === integration.integration_id}>
                        Test
                      </Btn>
                      <Btn icon={Settings2} onClick={() => startEdit(integration)}>
                        Configure
                      </Btn>
                      <Btn icon={FileClock} onClick={() => setLogsFor(integration)}>
                        Logs
                      </Btn>
                    </div>
                  </article>
                );
              })}
            </div>
          )}

          <div className="adm-block-title">
            <h2>Available integrations</h2>
            <span>Pick a service to connect</span>
          </div>
          <div className="adm-catalog">
            {INTEGRATION_TYPES.map((type) => {
              const meta = metaOf(type);
              const Icon = meta.icon;
              return (
                <button key={type} type="button" className="adm-catalog-item" onClick={() => startAdd(type)} aria-label={`Connect ${meta.label}`}>
                  <span className="adm-logo" style={{ ['--lg' as string]: meta.color }}><Icon aria-hidden /></span>
                  <span style={{ minWidth: 0 }}>
                    <strong>{meta.label}</strong>
                    <span className="adm-sub">{connectedTypes.has(type) ? 'Connected - add another' : meta.blurb}</span>
                  </span>
                </button>
              );
            })}
          </div>

          <ConnectorCatalog onPick={startAdd} />

          <JiraIssues workspaceId={workspaceId} />

          <SlackSend key={workspaceId} workspaceId={workspaceId} hasSlack={rows.some((i) => i.type === 'slack' && Boolean(i.enabled))} />

          <Panel
            title={<><Link2 aria-hidden /> Inbound webhook endpoints</>}
            flush
            sub={
              <>
                Both endpoints reject unauthenticated calls. <b>Jira:</b> send the webhook secret as the{' '}
                <code>X-Anaveshak-Webhook-Secret</code> header (or <code>?secret=</code> if Jira cannot send headers; URLs can leak into logs).{' '}
                <b>Slack:</b> paste your Slack app&apos;s Signing Secret into the integration; requests are verified with Slack&apos;s HMAC signature.
              </>
            }
          >
            {[
              { label: 'Jira', url: webhookUrls.jira },
              { label: 'Slack', url: webhookUrls.slack },
            ].map((item) => (
              <div key={item.label} className="adm-endpoint">
                <b>{item.label}</b>
                <code title={item.url}>{item.url}</code>
                <CopyIconButton text={item.url} onCopied={() => addToast(`${item.label} webhook URL copied`, 'success')} />
              </div>
            ))}
          </Panel>

          <Panel title="Recent sync links" flush sub={links.length ? `Latest ${Math.min(links.length, 20)} of ${links.length}` : undefined}>
            {linksQuery.isError ? (
              <ErrorBlock title="Could not load sync links" error={errorText(linksQuery.error)} onRetry={() => linksQuery.refetch()} />
            ) : links.length > 0 ? (
              <div className="adm-tablewrap">
                <table className="tz-table" style={{ ['--min-w' as string]: '640px' }}>
                  <thead>
                    <tr>
                      <th>Provider</th>
                      <th>External ID</th>
                      <th>Status</th>
                      <th>Direction</th>
                      <th>Synced</th>
                    </tr>
                  </thead>
                  <tbody>
                    {links.slice(0, 20).map((link) => (
                      <tr key={link.link_id}>
                        <td>{link.provider}</td>
                        <td className="tz-mono">
                          {link.external_url ? (
                            <a href={link.external_url} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)' }}>
                              {link.external_id}
                            </a>
                          ) : (
                            link.external_id
                          )}
                        </td>
                        <td>{link.external_status || '—'}</td>
                        <td>{link.sync_direction || '—'}</td>
                        <td>
                          {link.last_synced_at ? (
                            <span title={formatDate(new Date(link.last_synced_at * 1000).toISOString(), 'PPp')}><Rel value={link.last_synced_at} /></span>
                          ) : (
                            '—'
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyBlock icon={Link2} title="No sync links yet" text="Create a Jira issue from a finding to populate this table." />
            )}
          </Panel>
        </>
      )}

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        width={520}
        title={editingIntegration ? 'Edit Integration' : 'Add Integration'}
        subtitle={editingIntegration ? metaOf(editingIntegration.type).label : 'Connect an external service.'}
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="integration-form" tone="primary" loading={createMutation.isPending || updateMutation.isPending}>
              {editingIntegration ? 'Update' : 'Create'} Integration
            </Btn>
          </>
        }
      >
        <form id="integration-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="Name" error={errors.name?.message} required>
            <input {...register('name')} type="text" placeholder="My Slack Integration" autoComplete="off" />
          </Field>

          <Field label="Type">
            <select {...register('type')} aria-readonly={Boolean(editingIntegration)} style={editingIntegration ? { pointerEvents: 'none', opacity: 0.6 } : undefined} tabIndex={editingIntegration ? -1 : undefined}>
              {Array.from(new Set([...INTEGRATION_TYPES, selectedType])).map((type) => (
                <option key={type} value={type}>
                  {type.charAt(0).toUpperCase() + type.slice(1)}
                </option>
              ))}
            </select>
          </Field>

          <div className="tz-label" style={{ margin: '4px 0 10px' }}>Configuration</div>
          {!INTEGRATION_CONFIGS[selectedType] && (
            <Field label="Config (JSON)" error={rawError} hint='Keys depend on the connector, for example {"url": "...", "api_token": "..."}.'>
              <textarea rows={8} className="font-code" value={rawConfig} onChange={(e) => setRawConfig(e.target.value)} spellCheck={false} />
            </Field>
          )}
          {configFields.map((field) => (
            <Field key={field.key} label={field.label} required={field.required}>
              {field.type === 'textarea' ? (
                <textarea {...register(`config.${field.key}` as any)} rows={3} className="font-code" placeholder="{}" />
              ) : (
                <input {...register(`config.${field.key}` as any)} type={field.type} autoComplete={field.type === 'password' ? 'new-password' : 'off'} />
              )}
            </Field>
          ))}

          <SwitchRow title="Enabled" help="Enable this integration" checked={Boolean(enabled)} onChange={(v) => setValue('enabled', v)} />
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(del.pending)}
        title="Delete integration"
        confirmLabel="Delete integration"
        busy={deleteMutation.isPending}
        onCancel={del.clear}
        onConfirm={() => {
          if (del.pending) deleteMutation.mutate(del.pending.integration_id, { onSettled: del.clear });
        }}
      >
        Delete the integration <b>{del.pending?.name}</b>? Notifications and issue sync through it will stop.
      </ConfirmDialog>
      <ConfirmDialog
        open={Boolean(probe.pending)}
        tone="primary"
        title="Test connection"
        confirmLabel="Run test"
        onCancel={probe.clear}
        onConfirm={() => {
          if (probe.pending) testMutation.mutate(probe.pending.integration_id);
          probe.clear();
        }}
      >
        This contacts the external service configured in <b>{probe.pending?.name}</b>. Webhook-style connectors may post a visible test message.
      </ConfirmDialog>
      <IntegrationLogs workspaceId={workspaceId} integration={logsFor} onClose={() => setLogsFor(null)} />
      <ConfirmDialog
        open={Boolean(rotate.pending)}
        title="Rotate webhook secret"
        confirmLabel="Generate new secret"
        busy={rotateMutation.isPending}
        onCancel={rotate.clear}
        onConfirm={() => {
          if (rotate.pending) rotateMutation.mutate(rotate.pending.integration_id, { onSettled: rotate.clear });
        }}
      >
        Generate a new inbound webhook secret? <b>The current one stops working immediately.</b>
      </ConfirmDialog>
    </div>
  );
}
