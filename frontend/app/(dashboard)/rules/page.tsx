'use client';

import { ConsoleHeader } from '@/components/console';
import { useMemo, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { rulesApi, Rule, RuleCreate } from '@/lib/api/rules';
import { NeonButton } from '@/components/ui/NeonButton';
import { Shield, Plus, Trash2, Edit, AlertTriangle, RefreshCw, SearchX } from 'lucide-react';
import { Eye } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { Btn } from '@/components/admin/AdminKit';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { EmptyBlock, RelTime, SkeletonRows, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Chip, Drawer, Field, RowMenu, SearchBox, Switch } from '../_ops/ops';

const ruleSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  pattern: z.string().min(1, 'Pattern is required'),
  priority: z.number().min(0).max(100).default(0),
  active: z.boolean().default(true),
});

type RuleForm = z.infer<typeof ruleSchema>;

export default function RulesPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingRule, setEditingRule] = useState<Rule | null>(null);
  const [activeOnly, setActiveOnly] = useState(false);
  const [q, setQ] = useState('');
  const [viewing, setViewing] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const { data: rules, isLoading, isError, refetch } = useQuery({
    queryKey: ['rules', activeOnly],
    queryFn: () => rulesApi.list(activeOnly),
  });

  const createMutation = useMutation({
    mutationFn: (data: RuleCreate) => rulesApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rules'] });
      setShowCreateModal(false);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<RuleCreate> }) =>
      rulesApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rules'] });
      setEditingRule(null);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => rulesApi.delete(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rules'] });
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) =>
      rulesApi.update(id, { active }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['rules'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    reset,
    setValue,
    watch,
  } = useForm<z.input<typeof ruleSchema>, unknown, RuleForm>({
    resolver: zodResolver(ruleSchema),
    defaultValues: {
      name: '',
      pattern: '',
      priority: 0,
      active: true,
    },
  });

  const isActive = watch('active');

  const onSubmit = (data: RuleForm) => {
    if (editingRule) {
      updateMutation.mutate({ id: editingRule.rule_id, data });
    } else {
      createMutation.mutate(data);
    }
    reset();
  };

  const closeDrawer = () => {
    setShowCreateModal(false);
    setEditingRule(null);
    reset();
  };

  const startEdit = (rule: Rule) => {
    setEditingRule(rule);
    setValue('name', rule.name);
    setValue('pattern', rule.pattern);
    setValue('priority', rule.priority);
    setValue('active', rule.active);
    setShowCreateModal(true);
  };

  const all: Rule[] = rules || [];
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const filtered = needle ? all.filter((r) => `${r.name} ${r.pattern}`.toLowerCase().includes(needle)) : all;
    return [...filtered].sort((a, b) => (b.priority ?? 0) - (a.priority ?? 0));
  }, [all, q]);
  const activeCount = all.filter((r) => r.active).length;

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Detection Rules']} title="Detection Rules" icon={Shield} subtitle="Create and manage custom detection rules with regex patterns" actions={<><NeonButton onClick={() => {
          setEditingRule(null);
          reset();
          setShowCreateModal(true);
        }}>
          <Plus className="w-4 h-4 mr-2" />
          Create Rule
        </NeonButton></>} />

      <div className="tz-strip" aria-label="Rule summary">
        <StripCell label="Rules" sub={activeOnly ? 'Active only' : 'All rules'}>{isLoading ? '-' : all.length}</StripCell>
        <StripCell label="Active" sub="Evaluated during scans">{isLoading ? '-' : activeCount}</StripCell>
        <StripCell label="Inactive" sub="Skipped">{isLoading ? '-' : all.length - activeCount}</StripCell>
        <StripCell label="Highest priority" sub="Higher runs first">{isLoading || all.length === 0 ? '-' : Math.max(...all.map((r) => r.priority ?? 0))}</StripCell>
      </div>

      <section className="tz-card" aria-label="Detection rules">
        <div className="tz-toolbar">
          <SearchBox value={q} onChange={setQ} placeholder="Search rule name or pattern..." label="Search rules" />
          <span className="tz-group" role="group" aria-label="Rule status">
            <Chip active={!activeOnly} onClick={() => setActiveOnly(false)}>All Rules</Chip>
            <Chip active={activeOnly} onClick={() => setActiveOnly(true)}>Active Only</Chip>
          </span>
        </div>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load rules" text="The API did not respond. Check the connection and try again.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && rows.length === 0 ? (
          <EmptyBlock icon={q ? SearchX : Shield} title={q ? 'No rules match' : 'No detection rules'} text={q ? 'Try a different name or pattern.' : 'Create a regex rule to flag custom patterns in responses.'}>
            {!q && (
              <button type="button" className="tz-btn" data-tone="primary" onClick={() => { setEditingRule(null); reset(); setShowCreateModal(true); }}>
                <Plus /> Create Rule
              </button>
            )}
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Pattern</th>
                  <th className="tz-num">Priority</th>
                  <th>Created</th>
                  <th>Status</th>
                  <th className="tz-col-act">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={7} cols={6} />
              ) : (
                <tbody>
                  {rows.map((rule) => (
                    <tr key={rule.rule_id} className="tz-row" onClick={() => setViewing(rule.rule_id)}>
                      <td>
                        <div className="tz-cell-title" style={{ maxWidth: 260 }} title={rule.name}>{rule.name}</div>
                      </td>
                      <td>
                        <code className="tz-mono tz-ellipsis" style={{ maxWidth: 380 }} title={rule.pattern}>{rule.pattern}</code>
                      </td>
                      <td className="tz-num">
                        <Tag tone={rule.priority >= 70 ? 'amber' : undefined}>{rule.priority}</Tag>
                      </td>
                      <td><RelTime value={rule.created_at} seconds /></td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
                          <Switch
                            label={rule.active ? `Deactivate ${rule.name}` : `Activate ${rule.name}`}
                            checked={rule.active}
                            onChange={() => toggleActiveMutation.mutate({ id: rule.rule_id, active: !rule.active })}
                          />
                          <span className="tz-muted" style={{ fontSize: 12 }}>{rule.active ? 'Active' : 'Inactive'}</span>
                        </span>
                      </td>
                      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                        <RowMenu
                          label={`Actions for ${rule.name}`}
                          items={[
                            { label: 'View details', icon: Eye, onClick: () => setViewing(rule.rule_id) },
                            { label: 'Edit', icon: Edit, onClick: () => startEdit(rule) },
                            {
                              label: 'Delete',
                              icon: Trash2,
                              danger: true,
                              onClick: () => {
                                if (confirm('Are you sure you want to delete this rule?')) {
                                  deleteMutation.mutate(rule.rule_id);
                                }
                              },
                            },
                          ]}
                        />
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
        queryKey="rules"
        fetcher={() => rulesApi.get(viewing!)}
        title="Detection rule"
        onClose={() => setViewing(null)}
        rows={(r) => [
          { label: 'Rule ID', value: r.rule_id, mono: true },
          { label: 'Name', value: r.name },
          { label: 'Priority', value: r.priority },
          { label: 'Status', value: r.active ? 'Active' : 'Inactive' },
          { label: 'Owner', value: r.user_id, mono: true },
          { label: 'Created', value: when(r.created_at) },
          { label: 'Updated', value: when(r.updated_at) },
        ]}
        actions={(r) => <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(r); }}>Edit</Btn>}
      >
        {(r) => (
          <>
            <div className="tz-label">Pattern</div>
            <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{r.pattern}</pre>
          </>
        )}
      </RecordDrawer>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title={editingRule ? 'Edit Rule' : 'Create Rule'}
        sub="Rules match a regular expression against scan responses."
        footer={
          <>
            <button type="button" className="tz-btn" onClick={closeDrawer}>
              Cancel
            </button>
            <button type="submit" form="rule-form" className="tz-btn" data-tone="primary" disabled={createMutation.isPending || updateMutation.isPending}>
              {editingRule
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
        <form id="rule-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Name" error={errors.name?.message}>
            <input {...register('name')} placeholder="Rule Name" />
          </Field>
          <Field label="Regex Pattern" error={errors.pattern?.message}>
            <textarea {...register('pattern')} className="ops-mono" placeholder="Enter regex pattern" rows={4} />
          </Field>
          <Field label="Priority (0-100)" error={errors.priority?.message} hint="Higher priority rules are evaluated first.">
            <input type="number" {...register('priority', { valueAsNumber: true })} min={0} max={100} />
          </Field>
          <div className="ops-setting" style={{ borderTop: '1px solid var(--hair)' }}>
            <div>
              <b>Active</b>
              <small>Evaluate this rule during scans</small>
            </div>
            <Switch label="Active" checked={Boolean(isActive)} onChange={(next) => setValue('active', next)} />
          </div>
        </form>
      </Drawer>
    </div>
  );
}
