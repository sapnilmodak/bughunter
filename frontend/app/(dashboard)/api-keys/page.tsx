'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { apiKeysApi, APIKey, APIKeyCreate } from '@/lib/api/api_keys';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Key, Plus, Trash2, KeyRound } from 'lucide-react';
import { formatDate } from '@/lib/utils/formatters';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Avatar, Btn, Cell, ConfirmDialog, Dot, Drawer, ErrorBlock, Field, FilterChips, LoadingBlock, Rel, RowMenu,
  SearchBox, SecretReveal, Strip, TableFoot, Tag, usePending,
} from '@/components/admin/AdminKit';

const apiKeySchema = z.object({
  name: z.string().min(1, 'Name is required'),
  expires_at: z.number().optional(),
});

type APIKeyForm = z.infer<typeof apiKeySchema>;

type Filter = 'all' | 'active' | 'expiring' | 'expired';
const DAY = 86400;

function keyState(k: APIKey, nowSec: number): Filter {
  if (k.expires_at && k.expires_at < nowSec) return 'expired';
  if (k.expires_at && k.expires_at - nowSec < 30 * DAY) return 'expiring';
  return 'active';
}

export default function APIKeysPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const del = usePending<APIKey>();
  const queryClient = useQueryClient();

  const { data: apiKeys, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['api-keys'],
    queryFn: () => apiKeysApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: (data: APIKeyCreate) => apiKeysApi.create(data),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['api-keys'] });
      setShowCreateModal(false);
      setNewKey(data.key);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => apiKeysApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['api-keys'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
  } = useForm<APIKeyForm>({
    resolver: zodResolver(apiKeySchema),
    defaultValues: {
      name: '',
    },
  });

  const onSubmit = (data: APIKeyForm) => {
    createMutation.mutate(data);
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    reset();
  };

  const rows = apiKeys ?? [];
  const nowSec = Math.floor(Date.now() / 1000);
  const stats = useMemo(() => {
    const by = (s: Filter) => rows.filter((k) => keyState(k, nowSec) === s).length;
    return {
      active: by('active'),
      expiring: by('expiring'),
      expired: by('expired'),
      uses: rows.reduce((n, k) => n + (k.usage_count || 0), 0),
      lastUsed: rows.reduce((m, k) => Math.max(m, k.last_used || 0), 0),
    };
  }, [rows, nowSec]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter(
      (k) =>
        (filter === 'all' || keyState(k, nowSec) === filter) &&
        (!q || k.name.toLowerCase().includes(q) || (k.key_prefix || '').toLowerCase().includes(q)),
    );
  }, [rows, query, filter, nowSec]);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'API Keys']}
        title="API Keys"
        icon={Key}
        subtitle="Manage API keys for programmatic access"
        actions={
          <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
            Create API Key
          </Btn>
        }
      />

      {newKey && (
        <SecretReveal
          title="New API Key Created"
          note="Save this key now. You won't be able to see it again!"
          secret={newKey}
          onDismiss={() => setNewKey(null)}
        />
      )}

      {isLoading ? (
        <LoadingBlock cells={4} rows={5} cols={6} />
      ) : isError ? (
        <ErrorBlock title="Could not load API keys" error={error} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={KeyRound} title="No API keys" text="Create a key to call the API from scripts and CI. Keys are shown once, at creation.">
            <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
              Create API Key
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Total keys">{rows.length}</Cell>
            <Cell label="Active" sub={stats.expired ? `${stats.expired} expired` : 'None expired'}>{stats.active + stats.expiring}</Cell>
            <Cell label="Expiring soon" sub="Within 30 days">{stats.expiring}</Cell>
            <Cell label="Total requests" sub={stats.lastUsed ? <>Last used <Rel value={stats.lastUsed} /></> : 'Never used'}>
              {stats.uses.toLocaleString()}
            </Cell>
          </Strip>

          <div className="adm-panel">
            <div className="tz-toolbar">
              <SearchBox value={query} onChange={setQuery} placeholder="Search by name or key prefix" />
              <FilterChips<Filter>
                label="State"
                value={filter}
                onChange={setFilter}
                options={[
                  { key: 'all', label: 'All', count: rows.length },
                  { key: 'active', label: 'Active', count: stats.active },
                  { key: 'expiring', label: 'Expiring', count: stats.expiring },
                  { key: 'expired', label: 'Expired', count: stats.expired },
                ]}
              />
            </div>
            <div className="adm-tablewrap">
              <table className="tz-table" style={{ ['--min-w' as string]: '860px' }}>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Key</th>
                    <th>Status</th>
                    <th className="tz-num">Usage</th>
                    <th>Last used</th>
                    <th>Expires</th>
                    <th className="tz-col-act" aria-label="Actions" />
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((key) => {
                    const state = keyState(key, nowSec);
                    return (
                      <tr key={key.key_id}>
                        <td>
                          <div className="adm-ident">
                            <Avatar name={key.name} icon={Key} square />
                            <div>
                              <span className="tz-cell-title" style={{ maxWidth: 260 }} title={key.name}>{key.name}</span>
                              <span className="tz-cell-sub">Created <Rel value={key.created_at} /></span>
                            </div>
                          </div>
                        </td>
                        <td>
                          <code className="tz-mono">{key.key_prefix}…</code>
                        </td>
                        <td>
                          <Dot tone={state === 'active' ? 'green' : state === 'expiring' ? 'amber' : 'red'}>
                            {state === 'active' ? 'Active' : state === 'expiring' ? 'Expiring' : 'Expired'}
                          </Dot>
                        </td>
                        <td className="tz-num">
                          <Tag>{(key.usage_count ?? 0).toLocaleString()} uses</Tag>
                        </td>
                        <td>
                          <Rel value={key.last_used} />
                        </td>
                        <td>
                          {key.expires_at ? <span className="tz-time" title={formatDate(key.expires_at * 1000)}>{formatDate(key.expires_at * 1000, 'PP')}</span> : <span className="tz-muted">Never</span>}
                        </td>
                        <td className="tz-col-act">
                          <RowMenu
                            label={`Actions for ${key.name}`}
                            items={[{ label: 'Revoke key', icon: Trash2, tone: 'danger', onClick: () => del.ask(key) }]}
                          />
                        </td>
                      </tr>
                    );
                  })}
                  {filtered.length === 0 && (
                    <tr>
                      <td colSpan={7}>
                        <EmptyBlock icon={Key} title="No matching keys" text="Adjust the search or filter." />
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <TableFoot shown={filtered.length} total={rows.length} noun="keys" />
          </div>
        </>
      )}

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title="Create API Key"
        subtitle="The full key is displayed once after creation."
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="apikey-form" tone="primary" loading={createMutation.isPending}>
              {createMutation.isPending ? 'Creating...' : 'Create'}
            </Btn>
          </>
        }
      >
        <form id="apikey-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="Name" error={errors.name?.message} hint="Use a name that identifies where the key is used, for example ci-pipeline." required>
            <input {...register('name')} placeholder="My API Key" autoComplete="off" />
          </Field>
        </form>
      </Drawer>

      <ConfirmDialog
        open={Boolean(del.pending)}
        title="Revoke API key"
        confirmLabel="Revoke key"
        busy={deleteMutation.isPending}
        onCancel={del.clear}
        onConfirm={() => {
          if (del.pending) deleteMutation.mutate(del.pending.key_id, { onSettled: del.clear });
        }}
      >
        Are you sure you want to delete the API key <b>{del.pending?.name}</b>? Anything using it will stop authenticating immediately.
      </ConfirmDialog>
    </div>
  );
}
