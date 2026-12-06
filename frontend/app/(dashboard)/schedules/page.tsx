'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { schedulesApi, Schedule, ScheduleCreate, ScheduleType } from '@/lib/api/schedules';
import { feedIntelApi } from '@/lib/api/feed-intel';
import { NeonButton } from '@/components/ui/NeonButton';
import { Clock, Plus, Trash2, Edit, Eye, Play, Pause, RefreshCw, History, AlertTriangle, Repeat } from 'lucide-react';
import { RecordDrawer, when } from '@/components/features/records/RecordDrawer';
import { Btn, ConfirmDialog, usePending } from '@/components/admin/AdminKit';
import { errorText, mergeScanConfig } from '@/lib/admin/areaLogic';
import { useUIStore } from '@/lib/store/uiStore';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Card, EmptyBlock, RelTime, SkeletonRows, StatusDot, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, Field, RowMenu, Switch, humanCron } from '../_ops/ops';

const SCANNER_MODULE_OPTIONS = [
  { value: 'network-device-posture', label: 'Router/Switch/Firewall Posture', targetLabel: 'Device IP', targetPlaceholder: '10.0.1.1' },
  { value: 'credentialed-infrastructure', label: 'Credentialed Host Scan + CVE Match', targetLabel: 'Host IP', targetPlaceholder: '10.0.1.5' },
  { value: 'active-directory-ldap', label: 'Active Directory / LDAP Security', targetLabel: 'LDAP URL', targetPlaceholder: 'ldap://dc.example.com:389' },
  { value: 'cloud-snapshot-scan', label: 'Cloud Snapshot Scan (AWS EBS)', targetLabel: 'Snapshot ID', targetPlaceholder: 'snap-0123456789abcdef0' },
] as const;

const scheduleSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  cron_expression: z.string().regex(/^(\*|([0-9]|[1-5][0-9])|\*\/([0-9]|[1-5][0-9])) (\*|([0-9]|1[0-9]|2[0-3])|\*\/([0-9]|1[0-9]|2[0-3])) (\*|([1-9]|[12][0-9]|3[01])|\*\/([1-9]|[12][0-9]|3[01])) (\*|([1-9]|1[0-2])|\*\/([1-9]|1[0-2])) (\*|([0-6])|\*\/([0-6]))$/, 'Invalid cron expression'),
  schedule_type: z.enum(['web_scan', 'network_discovery', 'scanner_module']),
  module_id: z.string().optional(),
  target: z.string().min(1, 'Target is required'),
  active: z.boolean().default(true),
}).superRefine(({ schedule_type, target, module_id }, ctx) => {
  if (schedule_type === 'web_scan' && !z.string().url().safeParse(target).success) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['target'], message: 'Enter a valid URL' });
  }
  if (schedule_type === 'network_discovery' && !/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(\/(?:[0-9]|[12]\d|3[0-2]))?$/.test(target)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['target'], message: 'Enter an IPv4 address or CIDR range' });
  }
  if (schedule_type === 'scanner_module' && !module_id) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: ['module_id'], message: 'Select a scanner module' });
  }
});

type ScheduleForm = z.infer<typeof scheduleSchema>;

const CRON_PRESETS = [
  { label: 'Every Minute', value: '* * * * *' },
  { label: 'Every Hour', value: '0 * * * *' },
  { label: 'Daily (Midnight)', value: '0 0 * * *' },
  { label: 'Weekly (Monday)', value: '0 0 * * 1' },
  { label: 'Monthly (1st)', value: '0 0 1 * *' },
];

const SCHEDULE_TYPE_LABELS: Record<ScheduleType, string> = {
  web_scan: 'Web Scan',
  network_discovery: 'Network Discovery',
  scanner_module: 'Scanner Module',
};

export default function SchedulesPage() {
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<Schedule | null>(null);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const failed = (e: unknown) => addToast(errorText(e), 'error');
  const [viewing, setViewing] = useState<string | null>(null);
  const run = usePending<Schedule>();
  const remove = usePending<Schedule>();

  const toggleMutation = useMutation({
    mutationFn: ({ id, active }: { id: string; active: boolean }) => (active ? schedulesApi.resume(id) : schedulesApi.pause(id)),
    onSuccess: (res) => {
      addToast(res.message, 'success');
      queryClient.invalidateQueries({ queryKey: ['schedules'] });
    },
    onError: failed,
  });

  // The server recomputes the next run on resume, so nothing overdue fires immediately.
  const setActive = (schedule: Schedule, active: boolean) => toggleMutation.mutate({ id: schedule.schedule_id, active });

  const { data: schedules, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['schedules'],
    queryFn: () => schedulesApi.list(),
    refetchInterval: 30000, // Auto-refresh every 30 seconds
  });

  const loopStatusQuery = useQuery({
    queryKey: ['schedules', 'loop-status'],
    queryFn: () => schedulesApi.loopStatus(),
    refetchInterval: 10000,
  });

  const reevalRunsQuery = useQuery({
    queryKey: ['feed-intel', 'reeval-runs'],
    queryFn: () => feedIntelApi.reevalRuns(10),
    refetchInterval: 30000,
  });

  const setLoopEnabledMutation = useMutation({
    mutationFn: (enabled: boolean) => schedulesApi.setLoopEnabled(enabled),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['schedules', 'loop-status'] });
    },
  });

  const createMutation = useMutation({
    mutationFn: (data: ScheduleCreate) => schedulesApi.create(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['schedules'] });
      closeDrawer();
    },
    onError: failed,
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<ScheduleCreate> }) =>
      schedulesApi.update(id, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['schedules'] });
      closeDrawer();
    },
    onError: failed,
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => schedulesApi.delete(id),
    onError: failed,
    onSettled: () => remove.clear(),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['schedules'] });
    },
  });

  const triggerMutation = useMutation({
    mutationFn: (id: string) => schedulesApi.trigger(id),
    onError: failed,
    onSettled: () => run.clear(),
    onSuccess: () => {
      addToast('Run started', 'success');
      queryClient.invalidateQueries({ queryKey: ['schedules'] });
    },
  });

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
    reset,
  } = useForm<z.input<typeof scheduleSchema>, unknown, ScheduleForm>({
    resolver: zodResolver(scheduleSchema),
    defaultValues: {
      name: '',
      cron_expression: '0 0 * * *',
      schedule_type: 'web_scan',
      module_id: '',
      target: '',
      active: true,
    },
  });

  const onSubmit = (data: ScheduleForm) => {
    const scheduleData: ScheduleCreate = {
      name: data.name,
      cron_expression: data.cron_expression,
      scan_config:
        data.schedule_type === 'scanner_module'
          ? { module_id: data.module_id, target: data.target, config: {} }
          : { target: data.target },
      active: data.active,
      schedule_type: data.schedule_type,
    };

    if (editingSchedule) {
      updateMutation.mutate({
        id: editingSchedule.schedule_id,
        data: { ...scheduleData, scan_config: mergeScanConfig(editingSchedule.scan_config, scheduleData.scan_config) },
      });
    } else {
      createMutation.mutate(scheduleData);
    }
  };

  function closeDrawer() {
    setShowCreateModal(false);
    setEditingSchedule(null);
    reset();
  }

  const startEdit = (schedule: Schedule) => {
    setEditingSchedule(schedule);
    setValue('name', schedule.name);
    setValue('cron_expression', schedule.cron_expression);
    setValue('schedule_type', schedule.schedule_type || 'web_scan');
    setValue('module_id', schedule.scan_config?.module_id || '');
    setValue('target', schedule.scan_config?.target || '');
    setValue('active', schedule.active);
    setShowCreateModal(true);
  };

  const list = schedules || [];
  const activeCount = list.filter((s) => s.active).length;
  const nextRun = list.filter((s) => s.active && s.next_run).reduce<number>((m, s) => (m === 0 || (s.next_run as number) < m ? (s.next_run as number) : m), 0);
  const loop = loopStatusQuery.data;
  const scheduleType = watch('schedule_type');
  const cronValue = watch('cron_expression');

  const targetText = (schedule: Schedule) =>
    schedule.schedule_type === 'scanner_module' && schedule.scan_config?.module_id
      ? `${SCANNER_MODULE_OPTIONS.find((m) => m.value === schedule.scan_config?.module_id)?.label || schedule.scan_config.module_id} — ${schedule.scan_config?.target || 'N/A'}`
      : schedule.scan_config?.target || 'N/A';

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Operations', 'Scheduled Scans']}
        title="Scheduled Scans"
        icon={Clock}
        subtitle={`Automated scanning · ${schedules?.length || 0} schedules`}
        actions={
          <NeonButton onClick={() => setShowCreateModal(true)}>
            <Plus className="w-4 h-4 mr-2" />
            Create Schedule
          </NeonButton>
        }
      />

      <div className="tz-strip" aria-label="Schedule summary">
        <StripCell label="Schedules" sub="Configured">{isLoading ? '-' : list.length}</StripCell>
        <StripCell label="Active" sub="Will run on schedule">{isLoading ? '-' : activeCount}</StripCell>
        <StripCell label="Next run" sub="Soonest active schedule" small>
          {nextRun ? <RelTime value={nextRun} seconds /> : '-'}
        </StripCell>
        <div className="tz-strip-cell">
          <div className="tz-strip-label">Execution loop</div>
          <div className="tz-strip-value is-sm" style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <StatusDot status={loop?.running ? 'running' : 'cancelled'} label={loop?.running ? 'Running' : 'Stopped'} />
            <button
              type="button"
              className="tz-btn"
              style={{ height: 24 }}
              disabled={setLoopEnabledMutation.isPending}
              onClick={() => setLoopEnabledMutation.mutate(!loop?.enabled)}
            >
              {setLoopEnabledMutation.isPending ? 'Working...' : loop?.enabled ? 'Disable' : 'Enable'}
            </button>
          </div>
          <div className="tz-strip-sub">
            {loop?.last_tick ? `Last tick ${new Date(loop.last_tick * 1000).toLocaleTimeString()}` : 'No tick recorded yet.'}
          </div>
        </div>
      </div>

      <section className="tz-card" aria-label="Schedules">
        <header className="tz-card-head">
          <div>
            <h2 className="tz-card-title"><Repeat /> Schedules</h2>
            <p className="tz-card-sub">The loop periodically drives due schedules.</p>
          </div>
          <button type="button" className="tz-btn" onClick={() => void refetch()}><RefreshCw /> Refresh</button>
        </header>
        {isError ? (
          <EmptyBlock icon={AlertTriangle} tone="red" title="Unable to load schedules" text={errorText(error, 'The API did not respond. Check the connection and try again.')}>
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => void refetch()}>
              <RefreshCw /> Try again
            </button>
          </EmptyBlock>
        ) : !isLoading && list.length === 0 ? (
          <EmptyBlock icon={Clock} title="No Schedules" text="Create scheduled scans to automate security testing">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => setShowCreateModal(true)}>
              <Plus /> Create Your First Schedule
            </button>
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Schedule</th>
                  <th>Target</th>
                  <th>Next run</th>
                  <th>Last run</th>
                  <th>Enabled</th>
                  <th className="tz-col-act" style={{ width: 96 }}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {isLoading ? (
                <SkeletonRows rows={6} cols={7} />
              ) : (
                <tbody>
                  {list.map((schedule) => (
                    <tr key={schedule.schedule_id} className="tz-row" onClick={() => setViewing(schedule.schedule_id)}>
                      <td>
                        <div className="tz-cell-title" style={{ maxWidth: 260 }} title={schedule.name}>{schedule.name}</div>
                        <div style={{ marginTop: 4 }}>
                          <Tag tone={schedule.schedule_type === 'network_discovery' ? 'blue' : 'accent'}>
                            {SCHEDULE_TYPE_LABELS[schedule.schedule_type || 'web_scan']}
                          </Tag>
                        </div>
                      </td>
                      <td>
                        <div style={{ color: 'rgb(var(--c-text))' }}>{humanCron(schedule.cron_expression)}</div>
                        <code className="tz-mono tz-muted">{schedule.cron_expression}</code>
                      </td>
                      <td>
                        <span className="tz-ellipsis" style={{ maxWidth: 280 }} title={targetText(schedule)}>{targetText(schedule)}</span>
                      </td>
                      <td>{schedule.next_run ? <RelTime value={schedule.next_run} seconds /> : <span className="tz-muted">-</span>}</td>
                      <td>{schedule.last_run ? <RelTime value={schedule.last_run} seconds /> : <span className="tz-muted">Never</span>}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <Switch
                          label={schedule.active ? `Pause ${schedule.name}` : `Resume ${schedule.name}`}
                          checked={schedule.active}
                          disabled={toggleMutation.isPending}
                          onChange={(next) => setActive(schedule, next)}
                        />
                      </td>
                      <td className="tz-col-act" onClick={(e) => e.stopPropagation()}>
                        <span className="ops-sticky-actions">
                          <button
                            type="button"
                            className="tz-icon-btn"
                            aria-label={`Run ${schedule.name} now`}
                            title="Run now"
                            disabled={triggerMutation.isPending && triggerMutation.variables === schedule.schedule_id}
                            onClick={() => run.ask(schedule)}
                          >
                            <Play />
                          </button>
                          <RowMenu
                            label={`Actions for ${schedule.name}`}
                            items={[
                              { label: 'View details', icon: Eye, onClick: () => setViewing(schedule.schedule_id) },
                              { label: 'Edit', icon: Edit, onClick: () => startEdit(schedule) },
                              { label: schedule.active ? 'Pause' : 'Resume', icon: schedule.active ? Pause : Play, onClick: () => setActive(schedule, !schedule.active) },
                              { label: 'Delete', icon: Trash2, danger: true, onClick: () => remove.ask(schedule) },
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

      {/* Recent re-evaluation runs (triggered after ExploitDB/CVE feed sync) */}
      {(reevalRunsQuery.data?.length ?? 0) > 0 && (
        <Card title="Recent Re-evaluations" icon={History} sub="Triggered after Exploit-DB / CVE feed syncs." bodyClass="">
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Trigger</th>
                  <th className="tz-num">Scanned</th>
                  <th className="tz-num">Updated</th>
                  <th>Started</th>
                </tr>
              </thead>
              <tbody>
                {(reevalRunsQuery.data || []).map((run) => (
                  <tr key={run.run_id}>
                    <td>{run.trigger_source}</td>
                    <td className="tz-num">{run.findings_scanned}</td>
                    <td className="tz-num">{run.findings_updated}</td>
                    <td>
                      <RelTime value={run.started_at} seconds />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <RecordDrawer
        id={viewing}
        queryKey="schedules"
        fetcher={() => schedulesApi.get(viewing!)}
        title="Schedule"
        onClose={() => setViewing(null)}
        rows={(s) => [
          { label: 'Name', value: s.name },
          { label: 'Type', value: SCHEDULE_TYPE_LABELS[s.schedule_type || 'web_scan'] || s.schedule_type },
          { label: 'Cron', value: `${s.cron_expression} (${humanCron(s.cron_expression)})`, mono: true },
          { label: 'State', value: s.active ? 'Active' : 'Paused' },
          { label: 'Next run', value: s.next_run ? when(s.next_run) : 'Not set' },
          { label: 'Last run', value: when(s.last_run) },
          { label: 'Created', value: when(s.created_at) },
        ]}
        actions={(s) => (
          <>
            <Btn
              icon={s.active ? Pause : Play}
              loading={toggleMutation.isPending}
              onClick={() => { setViewing(null); setActive(s, !s.active); }}
            >
              {s.active ? 'Pause' : 'Resume'}
            </Btn>
            <Btn icon={Play} onClick={() => { setViewing(null); run.ask(s); }}>Run now</Btn>
            <Btn icon={Edit} onClick={() => { setViewing(null); startEdit(s); }}>Edit</Btn>
          </>
        )}
      >
        {(s) => (
          <>
            <div className="tz-label">Scan configuration</div>
            <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{JSON.stringify(s.scan_config ?? {}, null, 2)}</pre>
          </>
        )}
      </RecordDrawer>

      <ConfirmDialog
        open={Boolean(run.pending)}
        tone="primary"
        title="Run now"
        confirmLabel="Start run"
        busy={triggerMutation.isPending}
        onCancel={run.clear}
        onConfirm={() => run.pending && triggerMutation.mutate(run.pending.schedule_id)}
      >
        Start <b>{run.pending?.name}</b> against <b>{run.pending ? targetText(run.pending) : ''}</b> immediately? The regular cadence is not changed.
      </ConfirmDialog>
      <ConfirmDialog
        open={Boolean(remove.pending)}
        title="Delete schedule"
        confirmLabel="Delete schedule"
        busy={deleteMutation.isPending}
        onCancel={remove.clear}
        onConfirm={() => remove.pending && deleteMutation.mutate(remove.pending.schedule_id)}
      >
        Delete <b>{remove.pending?.name}</b>? It will not run again.
      </ConfirmDialog>

      <Drawer
        open={showCreateModal}
        onClose={closeDrawer}
        title={editingSchedule ? 'Edit Schedule' : 'Create Schedule'}
        sub="Cron-driven scans run only against authorized targets."
        footer={
          <>
            <button type="button" className="tz-btn" onClick={closeDrawer}>
              Cancel
            </button>
            <button type="submit" form="schedule-form" className="tz-btn" data-tone="primary" disabled={createMutation.isPending || updateMutation.isPending}>
              {createMutation.isPending || updateMutation.isPending ? 'Saving...' : `${editingSchedule ? 'Update' : 'Create'} Schedule`}
            </button>
          </>
        }
      >
        <form id="schedule-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Schedule Name" error={errors.name?.message}>
            <input {...register('name')} type="text" placeholder="Daily Security Scan" />
          </Field>

          <Field
            label="Scan Type"
            hint={
              scheduleType === 'network_discovery'
                ? 'Runs a periodic, authorized network rescan. The target must be an approved IPv4 address or CIDR range.'
                : scheduleType === 'scanner_module'
                  ? 'Periodically re-runs one scanner module. Each module has its own live-execution kill switch and authorization gate — this only schedules it, it does not bypass those.'
                  : undefined
            }
          >
            <select {...register('schedule_type')} disabled={Boolean(editingSchedule)}>
              <option value="web_scan">Web Scan</option>
              <option value="network_discovery">Network Discovery (CIDR/IP)</option>
              <option value="scanner_module">Scanner Module (Router/AD/Credentialed/Cloud)</option>
            </select>
          </Field>

          {scheduleType === 'scanner_module' && (
            <Field label="Module" error={errors.module_id?.message}>
              <select {...register('module_id')} disabled={Boolean(editingSchedule)}>
                <option value="">Select a module...</option>
                {SCANNER_MODULE_OPTIONS.map((m) => (
                  <option key={m.value} value={m.value}>{m.label}</option>
                ))}
              </select>
            </Field>
          )}

          <Field
            label={
              scheduleType === 'network_discovery'
                ? 'IP or CIDR Range'
                : scheduleType === 'scanner_module'
                  ? SCANNER_MODULE_OPTIONS.find((m) => m.value === watch('module_id'))?.targetLabel || 'Target'
                  : 'Target URL'
            }
            error={errors.target?.message}
          >
            <input
              {...register('target')}
              type={scheduleType === 'web_scan' ? 'url' : 'text'}
              placeholder={
                scheduleType === 'network_discovery'
                  ? '10.0.1.0/24 (authorized range only)'
                  : scheduleType === 'scanner_module'
                    ? SCANNER_MODULE_OPTIONS.find((m) => m.value === watch('module_id'))?.targetPlaceholder || ''
                    : 'https://in-scope-target.example (authorized URL only)'
              }
            />
          </Field>

          <div className="ops-field">
            <span className="ops-label">Cron Expression</span>
            <div className="tz-group">
              {CRON_PRESETS.map((preset) => (
                <button
                  key={preset.value}
                  type="button"
                  className="tz-chip"
                  aria-pressed={cronValue === preset.value}
                  onClick={() => setValue('cron_expression', preset.value)}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <input {...register('cron_expression')} type="text" placeholder="0 0 * * *" className="ops-mono" />
            <span className="ops-hint">
              {humanCron(cronValue)} &middot; Format: minute hour day month weekday (e.g., 0 0 * * * for daily at midnight)
            </span>
            {errors.cron_expression && <span className="ops-err">{errors.cron_expression.message}</span>}
          </div>

          <div className="ops-setting" style={{ borderTop: '1px solid var(--hair)' }}>
            <div>
              <b>Active</b>
              <small>Enable this schedule</small>
            </div>
            <Switch label="Active" checked={Boolean(watch('active'))} onChange={(next) => setValue('active', next)} />
          </div>
        </form>
      </Drawer>
    </div>
  );
}
