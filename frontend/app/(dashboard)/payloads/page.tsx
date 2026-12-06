'use client';

import { ConsoleHeader } from '@/components/console';
import { ValidationFixtureGenerator } from '@/components/features/ValidationFixtureGenerator';
import { PayloadReferenceFeed } from '@/components/features/PayloadReferenceFeed';
import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { payloadsApi, Payload, PayloadCreate } from '@/lib/api/payloads';
import { NeonButton } from '@/components/ui/NeonButton';
import { Code, Plus, Trash2, Edit, Eye, AlertTriangle, RefreshCw, SearchX, Copy, Check } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { Btn } from '@/components/admin/AdminKit';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { CodeBlock, EmptyBlock, RelTime, SkeletonRows, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Chip, Drawer, Field, RowMenu, SearchBox } from '../_ops/ops';

const payloadSchema = z.object({
  category: z.string().min(1, 'Category is required'),
  payload: z.string().min(1, 'Payload is required'),
  description: z.string().optional(),
});

type PayloadForm = z.infer<typeof payloadSchema>;

function CopyCell({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="tz-icon-btn"
      aria-label="Copy payload"
      title="Copy payload"
      onClick={async (e) => {
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1200);
        } catch {
          /* clipboard unavailable */
        }
      }}
    >
      {done ? <Check /> : <Copy />}
    </button>
  );
}

export default function PayloadsPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingPayload, setEditingPayload] = useState<Payload | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>('');
  const [q, setQ] = useState('');
  const [viewing, setViewing] = useState<string | null>(null);
  const [known, setKnown] = useState<string[]>([]);
  const queryClient = useQueryClient();

  const { data: payloads, isLoading, isError, refetch } = useQuery({
    queryKey: ['payloads', categoryFilter],
    queryFn: () => payloadsApi.list(categoryFilter || undefined),
  });

  const createMutation = useMutation({
    mutationFn: (data: PayloadCreate) => payloadsApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['payloads'] });
      setShowCreateModal(false);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<PayloadCreate> }) =>
      payloadsApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['payloads'] });
      setEditingPayload(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => payloadsApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['payloads'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
    setValue,
  } = useForm<PayloadForm>({
    resolver: zodResolver(payloadSchema),
    defaultValues: {
      category: '',
      payload: '',
      description: '',
    },
  });

  const onSubmit = (data: PayloadForm) => {
    if (editingPayload) {
      updateMutation.mutate({ id: editingPayload.payload_id, data });
    } else {
      createMutation.mutate(data);
    }
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    setEditingPayload(null);
    reset();
  };

  const startEdit = (payload: Payload) => {
    setEditingPayload(payload);
    setValue('category', payload.category);
    setValue('payload', payload.payload);
    setValue('description', payload.description || '');
    setShowCreateModal(true);
  };

  const openCreate = () => {
    setEditingPayload(null);
    reset();
    setShowCreateModal(true);
  };

  const all: Payload[] = payloads || [];
  // Keep every category ever seen so the chip row does not collapse when a filter is applied.
  useEffect(() => {
    const seen = all.map((p) => p.category);
    setKnown((prev) => {
      const next = Array.from(new Set([...prev, ...seen]));
      return next.length === prev.length ? prev : next;
    });
  }, [all]);
  const categories = known;

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return all;
    return all.filter((p) => `${p.category} ${p.payload} ${p.description || ''}`.toLowerCase().includes(needle));
  }, [all, q]);

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Payloads Library']} title="Payloads Library" icon={Code} subtitle="Manage custom payloads for testing" actions={<><Link href="/payloads/mutations" className="tz-btn">Mutation workbench</Link><NeonButton onClick={openCreate}>
          <Plus className="w-4 h-4 mr-2" />
          Add Payload
        </NeonButton></>} />

      <ValidationFixtureGenerator />
      <PayloadReferenceFeed />
      <div className="tz-strip" aria-label="Payload summary">
        <StripCell label="Payloads" sub={categoryFilter ? `In ${categoryFilter}` : 'In the library'}>{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="Categories" sub="Distinct attack classes">{categories.length}</StripCell>
        <StripCell label="Documented" sub="Have a description">{isLoading ? '-' : all.filter((p) => p.description).length}</StripCell>
      </div>

      <section className="tz-card" aria-label="Payloads">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search payloads..." label="Search payloads" />
          {categories.length > 0 && (
            <span className="tz-group" role="group" aria-label="Category">
              <span className="tz-group-label">Category</span>
              <Chip active={categoryFilter === ''} onClick={() => setCategoryFilter('')}>All</Chip>
              {categories.map((cat) => (
                <Chip key={cat} active={categoryFilter === cat} onClick={() => setCategoryFilter(cat)}>
                  {cat}
                </Chip>
              ))}
            </span>
          )}
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load payloads" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q ? SearchX : Code} title={q ? 'No payloads match' : 'No payloads yet'} text={q ? 'Try a different search.' : 'Add payload strings your scanners can reuse.'}>
            {!q && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={openCreate}>
                <Plus /> Add Payload
              </button>
            )}
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Category</th>
                  <th>Payload</th>
                  <th>Description</th>
                  <th>Created</th>
                  <th className="tz-col-act" style={{ width: 84 }}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={7} cols={5} />
              ) : (
                <tbody>
                  {rows.map((payload) => (
                    <tr key={payload.payload_id} className="tz-row" onClick={() => setViewing(payload.payload_id)}>
                      <td><Tag tone="accent">{payload.category}</Tag></td>
                      <td>
                        <code className="tz-mono tz-ellipsis" style={{ maxWidth: 380 }} title={payload.payload}>{payload.payload}</code>
                      </td>
                      <td>
                        <span className="tz-muted tz-ellipsis" style={{ maxWidth: 320 }}>{payload.description || 'No description'}</span>
                      </td>
                      <td><RelTime value={payload.created_at} seconds /></td>
                      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                        <span className="ops-sticky-actions">
                          <CopyCell text={payload.payload} />
                          <RowMenu
                            label={`Actions for ${payload.category} payload`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setViewing(payload.payload_id) },
                              { label: 'Edit', icon: Edit, onClick: () => startEdit(payload) },
                              {
                                label: 'Delete',
                                icon: Trash2,
                                danger: true,
                                onClick: () => {
                                  if (confirm('Are you sure you want to delete this payload?')) {
                                    deleteMutation.mutate(payload.payload_id);
                                  }
                                },
                              },
                            ]}
                          />
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </table>
          </div>
        )}
      </section>

      <RecordDrawer
        id={viewing}
        queryKey="payloads"
        fetcher={() => payloadsApi.get(viewing!)}
        title="Payload"
        onClose={() => setViewing(null)}
        rows={(p) => [
          { label: 'Payload ID', value: p.payload_id, mono: true },
          { label: 'Category', value: p.category },
          { label: 'Description', value: p.description || 'No description' },
          { label: 'Owner', value: p.user_id, mono: true },
          { label: 'Created', value: when(p.created_at) },
          { label: 'Updated', value: when(p.updated_at) },
        ]}
        actions={(p) => <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(p); }}>Edit</Btn>}
      >
        {(p) => <CodeBlock title="Payload" code={p.payload} maxHeight={320} />}
      </RecordDrawer>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title={editingPayload ? 'Edit Payload' : 'Add Payload'}
        sub={editingPayload ? editingPayload.payload_id : 'Custom test string for scanners.'}
        footer={
          <>
            <button type="button" className="tz-btn" onClick={closeDrawer}>
              Cancel
            </button>
            <button type="submit" form="payload-form" className="tz-btn" data-tone="primary" disabled={createMutation.isPending || updateMutation.isPending}>
              {editingPayload
                ? updateMutation.isPending
                  ? 'Updating...'
                  : 'Update'
                : createMutation.isPending
                ? 'Creating...'
                : 'Create'}
            </button>
          </>
        }
      >
        {editingPayload && <CodeBlock title="Current payload" code={editingPayload.payload} maxHeight={200} />}
        <form id="payload-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Category" error={errors.category?.message}>
            <input {...register('category')} placeholder="e.g., xss, sqli, command-injection" />
          </Field>
          <Field label="Payload" error={errors.payload?.message}>
            <textarea {...register('payload')} className="ops-mono" placeholder="Enter payload string" rows={5} />
          </Field>
          <Field label="Description">
            <textarea {...register('description')} placeholder="Payload description" rows={2} />
          </Field>
        </form>
      </Drawer>
    </div>
  );
}
