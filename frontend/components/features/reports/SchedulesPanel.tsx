'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CalendarClock, Download, History, Plus, Trash2 } from 'lucide-react';
import { Card, EmptyBlock, RelTime, SkeletonRows, StatusDot, Tag } from '@/components/features/scans/TriageKit';
import { QueryError, useGate } from '@/components/features/findings/workflow/shared';
import { reportsApi, type ReportRun } from '@/lib/api/reports';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/findings/workflow';
import { checkCron } from '@/lib/reports/forms';
import { Drawer, Field, humanCron } from '@/app/(dashboard)/_ops/ops';

const EMPTY = { scanId: '', templateId: '', schedule: '0 9 * * 1', format: 'html' };

export function SchedulesPanel({ scans }: { scans: { id: string; target: string }[] }) {
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const noWrite = useGate('reports:generate');
  const noDownload = useGate('reports:export');
  const [open, setOpen] = useState(false);
  const [runsFor, setRunsFor] = useState<string | null>(null);
  const [form, setForm] = useState(EMPTY);
  const [formError, setFormError] = useState('');

  const list = useQuery({ queryKey: ['report-schedules'], queryFn: () => reportsApi.listSchedules() });
  const templates = useQuery({ queryKey: ['report-templates'], queryFn: () => reportsApi.listTemplates() });
  const runs = useQuery({
    queryKey: ['report-schedule-runs', runsFor],
    queryFn: () => reportsApi.listScheduleRuns(runsFor!),
    enabled: Boolean(runsFor),
  });
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['report-schedules'] });

  const create = useMutation({
    mutationFn: reportsApi.createSchedule,
    onSuccess: () => {
      addToast('Schedule saved.', 'success');
      setOpen(false);
      refresh();
    },
    onError: (e) => setFormError(errorText(e)),
  });
  const remove = useMutation({
    mutationFn: (id: string) => reportsApi.deleteSchedule(id),
    onSuccess: () => {
      addToast('Schedule deleted.', 'success');
      refresh();
    },
    onError: (e) => addToast(errorText(e), 'error'),
  });
  const download = useMutation({
    mutationFn: async (run: ReportRun) => {
      const blob = await reportsApi.downloadRun(run.run_id);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = `report-${run.scan_id}.${run.format === 'markdown' ? 'md' : run.format}`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    onError: (e) => addToast(errorText(e, 'Download failed.'), 'error'),
  });

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.scanId) {
      setFormError('Select the scan to report on.');
      return;
    }
    try {
      create.mutate({
        scan_id: form.scanId,
        template_id: form.templateId || undefined,
        schedule: checkCron(form.schedule),
        format: form.format,
      });
      setFormError('');
    } catch (error) {
      setFormError(errorText(error));
    }
  };

  const rows = list.data?.schedules || [];
  const scanName = (id?: string | null) => (id ? scans.find((s) => s.id === id)?.target || id : 'Not set');
  const templateName = (id?: string | null) => (id ? templates.data?.find((t) => t.template_id === id)?.name || id : 'None');

  return (
    <Card
      title="Report schedules"
      icon={CalendarClock}
      sub="Reports are generated with your permissions at run time and kept here for download. They are not emailed."
      bodyClass=""
      aside={
        <button
          type="button"
          className="tz-btn"
          data-tone="primary"
          disabled={Boolean(noWrite)}
          title={noWrite || undefined}
          onClick={() => {
            setForm(EMPTY);
            setFormError('');
            setOpen(true);
          }}
        >
          <Plus /> New schedule
        </button>
      }
    >
      {list.data && !list.data.executor_enabled && (
        <div className="tz-note" data-tone="amber" role="note" style={{ margin: 12 }}>
          The server&apos;s schedule loop is off, so no schedule runs until an administrator enables it on the Schedules page.
        </div>
      )}
      {list.isError ? (
        <QueryError title="Unable to load schedules" error={list.error} onRetry={() => void list.refetch()} />
      ) : !list.isLoading && rows.length === 0 ? (
        <EmptyBlock icon={CalendarClock} title="No schedules" />
      ) : (
        <div className="tz-scroll">
          <table className="tz-table ops-table">
            <thead>
              <tr>
                <th>When</th>
                <th>Scan</th>
                <th>Template</th>
                <th>Format</th>
                <th>Last run</th>
                <th>Next run</th>
                <th className="tz-col-act"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            {list.isLoading ? (
              <SkeletonRows rows={3} cols={7} />
            ) : (
              <tbody>
                {rows.map((s) => (
                  <tr key={s.schedule_id}>
                    <td>
                      <div className="tz-cell-title">{humanCron(s.schedule)}</div>
                      <div className="tz-cell-sub tz-mono">{s.schedule}</div>
                    </td>
                    <td>{scanName(s.scan_id)}</td>
                    <td>{templateName(s.template_id)}</td>
                    <td><Tag>{String(s.format).toUpperCase()}</Tag></td>
                    <td>
                      {s.last_status ? <StatusDot status={s.last_status} /> : 'Never'}
                      {s.last_error && <div className="tz-cell-sub">{s.last_error}</div>}
                    </td>
                    <td>
                      {!s.runnable ? 'Never: no recorded owner. Recreate it.' : s.next_run ? <RelTime value={s.next_run} seconds /> : '-'}
                    </td>
                    <td className="tz-col-act">
                      <span className="tz-group" style={{ flexWrap: 'nowrap' }}>
                        <button type="button" className="tz-btn" onClick={() => setRunsFor(s.schedule_id)}>
                          <History /> Reports
                        </button>
                        <button
                          type="button"
                          className="tz-icon-btn"
                          aria-label="Delete schedule"
                          disabled={remove.isPending || Boolean(noWrite)}
                          title={noWrite || undefined}
                          onClick={() => window.confirm(`Delete the schedule "${s.schedule}" and its stored reports?`) && remove.mutate(s.schedule_id)}
                        >
                          <Trash2 />
                        </button>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </table>
        </div>
      )}

      <Drawer open={Boolean(runsFor)} onClose={() => setRunsFor(null)} title="Scheduled reports" sub="Most recent 20 runs.">
        {runs.isError ? (
          <QueryError title="Unable to load runs" error={runs.error} onRetry={() => void runs.refetch()} />
        ) : !runs.data ? (
          <span className="tz-skel" style={{ width: '60%' }} />
        ) : runs.data.length === 0 ? (
          <EmptyBlock icon={History} title="No runs yet" />
        ) : (
          <div style={{ display: 'grid', gap: 10 }}>
            {runs.data.map((run) => (
              <div key={run.run_id} style={{ display: 'flex', alignItems: 'center', gap: 10, justifyContent: 'space-between' }}>
                <span style={{ minWidth: 0 }}>
                  <StatusDot status={run.status} /> <RelTime value={run.created_at} seconds />
                  {run.error && <div className="tz-cell-sub">{run.error}</div>}
                </span>
                {run.status === 'completed' && (
                  <button
                    type="button"
                    className="tz-btn"
                    disabled={download.isPending || Boolean(noDownload)}
                    title={noDownload || undefined}
                    onClick={() => download.mutate(run)}
                  >
                    <Download /> {String(run.format).toUpperCase()}
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </Drawer>

      <Drawer
        open={open}
        onClose={() => setOpen(false)}
        title="New report schedule"
        sub="Generates a report for one scan on a cron schedule."
        footer={
          <>
            <button type="button" className="tz-btn" onClick={() => setOpen(false)}>Cancel</button>
            <button type="submit" form="schedule-form" className="tz-btn" data-tone="primary" disabled={create.isPending}>
              {create.isPending ? 'Saving...' : 'Save schedule'}
            </button>
          </>
        }
      >
        <form id="schedule-form" onSubmit={submit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <Field label="Cron expression" hint={humanCron(form.schedule)}>
            <input required className="tz-mono" value={form.schedule} onChange={(e) => setForm({ ...form, schedule: e.target.value })} />
          </Field>
          <Field label="Scan">
            <select required value={form.scanId} onChange={(e) => setForm({ ...form, scanId: e.target.value })}>
              <option value="">Select a scan...</option>
              {scans.map((s) => <option key={s.id} value={s.id}>{s.target}</option>)}
            </select>
          </Field>
          <Field label="Template (optional)" error={templates.isError ? errorText(templates.error) : undefined}>
            <select value={form.templateId} onChange={(e) => setForm({ ...form, templateId: e.target.value })}>
              <option value="">None</option>
              {(templates.data || []).map((t) => <option key={t.template_id} value={t.template_id}>{t.name}</option>)}
            </select>
          </Field>
          <Field label="Format">
            <select value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
              {['html', 'pdf', 'json', 'markdown'].map((f) => <option key={f} value={f}>{f}</option>)}
            </select>
          </Field>
          {formError && <div className="tz-note" data-tone="red" role="alert">{formError}</div>}
        </form>
      </Drawer>
    </Card>
  );
}
