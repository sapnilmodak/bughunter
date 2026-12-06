'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { retentionApi, RetentionPolicy, RetentionPolicyCreate } from '@/lib/api/retention';
import { EmptyBlock } from '@/components/features/scans/TriageKit';
import { Clock, Plus, Play, Archive, Trash2, Database } from 'lucide-react';
import { formatDate } from '@/lib/utils/formatters';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import {
  Avatar, Banner, Btn, Cell, ConfirmDialog, Drawer, ErrorBlock, Field, LoadingBlock, Rel, Strip, SwitchRow, Tag,
} from '@/components/admin/AdminKit';

const retentionSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  retention_days: z.number().min(1, 'Retention days must be at least 1'),
  scan_type: z.string().optional(),
  archive_before_delete: z.boolean().default(false),
});

type RetentionForm = z.infer<typeof retentionSchema>;

export default function RetentionPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [confirmRun, setConfirmRun] = useState(false);
  const [ran, setRan] = useState(false);
  const queryClient = useQueryClient();

  const { data: policies, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['retention-policies'],
    queryFn: () => retentionApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: (data: RetentionPolicyCreate) => retentionApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['retention-policies'] });
      setShowCreateModal(false);
    },
  });

  const executeMutation = useMutation({
    mutationFn: () => retentionApi.execute(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['retention-policies'] });
      queryClient.invalidateQueries({ queryKey: ['scans'] });
      setRan(true);
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
    watch,
    setValue,
  } = useForm<z.input<typeof retentionSchema>, unknown, RetentionForm>({
    resolver: zodResolver(retentionSchema),
    defaultValues: {
      name: '',
      retention_days: 30,
      archive_before_delete: false,
    },
  });

  const onSubmit = (data: RetentionForm) => {
    createMutation.mutate(data);
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    reset();
  };

  const rows = policies ?? [];
  const stats = useMemo(() => {
    const days = rows.map((p) => p.retention_days).filter((d) => typeof d === 'number');
    return {
      min: days.length ? Math.min(...days) : 0,
      max: days.length ? Math.max(...days) : 0,
      archived: rows.filter((p) => p.archive_before_delete).length,
      scoped: rows.filter((p) => p.scan_type).length,
    };
  }, [rows]);
  const archive = watch('archive_before_delete');

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Retention Policies']}
        title="Retention Policies"
        icon={Clock}
        subtitle="Manage data retention policies"
        actions={
          <>
            <Btn icon={Play} onClick={() => setConfirmRun(true)} disabled={executeMutation.isPending}>
              {executeMutation.isPending ? 'Executing...' : 'Execute Policies'}
            </Btn>
            <Btn
              tone="primary"
              icon={Plus}
              onClick={() => {
                reset();
                setShowCreateModal(true);
              }}
            >
              Create Policy
            </Btn>
          </>
        }
      />

      {ran && (
        <Banner tone="green" onDismiss={() => setRan(false)}>
          Retention policies executed. Expired data has been archived or removed according to each policy.
        </Banner>
      )}
      {executeMutation.isError && <Banner tone="red">{(executeMutation.error as Error)?.message || 'Policy execution failed'}</Banner>}

      {isLoading ? (
        <LoadingBlock cells={4} rows={0} />
      ) : isError ? (
        <ErrorBlock title="Could not load retention policies" error={error} onRetry={() => refetch()} />
      ) : rows.length === 0 ? (
        <div className="adm-panel">
          <EmptyBlock icon={Database} title="No retention policies" text="Define how long scan data is kept before it is archived or deleted.">
            <Btn tone="primary" icon={Plus} onClick={() => setShowCreateModal(true)}>
              Create Policy
            </Btn>
          </EmptyBlock>
        </div>
      ) : (
        <>
          <Strip>
            <Cell label="Policies">{rows.length}</Cell>
            <Cell label="Shortest window">{stats.min} <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}>days</span></Cell>
            <Cell label="Longest window">{stats.max} <span className="tz-muted" style={{ fontSize: 13, fontWeight: 400 }}>days</span></Cell>
            <Cell label="Archive first" sub={`${rows.length - stats.archived} delete directly`}>{stats.archived}</Cell>
          </Strip>

          <div className="adm-cards">
            {rows.map((policy: RetentionPolicy) => (
              <article key={policy.policy_id} className="adm-card">
                <div className="adm-card-top">
                  <Avatar name={policy.name} square icon={Clock} />
                  <div>
                    <h3 title={policy.name}>{policy.name}</h3>
                    <p className="adm-card-sub">Created <Rel value={policy.created_at} /></p>
                  </div>
                </div>
                <div className="adm-bigdays">
                  <b>{policy.retention_days}</b>
                  <span>days retained</span>
                </div>
                <div className="adm-policy-meta">
                  <Tag tone="blue">{policy.scan_type || 'All scan types'}</Tag>
                  {policy.archive_before_delete ? (
                    <Tag tone="green"><Archive style={{ width: 11, height: 11, marginRight: 4 }} aria-hidden />Archive before delete</Tag>
                  ) : (
                    <Tag tone="amber"><Trash2 style={{ width: 11, height: 11, marginRight: 4 }} aria-hidden />Delete directly</Tag>
                  )}
                </div>
                <div className="adm-card-foot">
                  <span className="tz-cell-sub" title={formatDate(policy.created_at * 1000)}>ID {policy.policy_id}</span>
                </div>
              </article>
            ))}
          </div>
        </>
      )}

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title="Create Retention Policy"
        subtitle="Data older than the retention window is archived or deleted when policies run."
        footer={
          <>
            <Btn onClick={closeDrawer}>Cancel</Btn>
            <Btn type="submit" form="retention-form" tone="primary" loading={createMutation.isPending}>
              {createMutation.isPending ? 'Creating...' : 'Create'}
            </Btn>
          </>
        }
      >
        <form id="retention-form" onSubmit={handleSubmit(onSubmit)}>
          <Field label="Name" error={errors.name?.message} required>
            <input {...register('name')} placeholder="Policy Name" autoComplete="off" />
          </Field>
          <Field label="Retention Days" error={errors.retention_days?.message} required>
            <input type="number" {...register('retention_days', { valueAsNumber: true })} min={1} />
          </Field>
          <Field label="Scan Type (Optional)" hint="Leave empty to apply to all scan types.">
            <input {...register('scan_type')} placeholder="Leave empty for all scan types" autoComplete="off" />
          </Field>
          <SwitchRow
            title="Archive before deleting"
            help="Keep a compressed copy before data is removed."
            checked={Boolean(archive)}
            onChange={(v) => setValue('archive_before_delete', v)}
          />
        </form>
      </Drawer>

      <ConfirmDialog
        open={confirmRun}
        title="Execute retention policies"
        confirmLabel="Execute policies"
        busy={executeMutation.isPending}
        onCancel={() => setConfirmRun(false)}
        onConfirm={() => executeMutation.mutate(undefined, { onSettled: () => setConfirmRun(false) })}
      >
        Run every retention policy now? Data older than each retention window will be <b>archived or deleted</b>, and deletion cannot be undone.
      </ConfirmDialog>
    </div>
  );
}
