'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { reportsApi } from '@/lib/api/reports';
import { scansApi } from '@/lib/api/scans';
import { NeonButton } from '@/components/ui/NeonButton';
import Link from 'next/link';
import { Braces, Download, FileCheck2, FileDown, FileText, Globe, LayoutTemplate, Plus } from 'lucide-react';
import { useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import { Card, EmptyBlock, RelTime, StatusDot, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, Field } from '../_ops/ops';
import { TemplatesPanel } from '@/components/features/reports/TemplatesPanel';
import { SchedulesPanel } from '@/components/features/reports/SchedulesPanel';
import { errorText } from '@/lib/findings/workflow';

const reportSchema = z.object({
  scan_id: z.string().min(1, 'Select a scan'),
  format: z.enum(['pdf', 'html', 'json']),
  template_id: z.string().optional(),
});

type ReportForm = z.infer<typeof reportSchema>;

const FORMATS = [
  { id: 'pdf', label: 'PDF report', icon: FileText, tone: 'red', text: 'Paginated, print-ready report with executive summary and finding detail. Best for auditors and sign-off.' },
  { id: 'html', label: 'HTML report', icon: Globe, tone: 'blue', text: 'Self-contained page you can open in any browser or attach to a ticket. Searchable and linkable.' },
  { id: 'json', label: 'JSON export', icon: Braces, tone: 'green', text: 'Machine-readable findings for pipelines, SIEM ingestion and ticketing automation.' },
] as const;

interface RecentReport {
  key: string;
  scan: string;
  format: string;
  at: number;
  url?: string;
}

export default function ReportsPage() {
  const [showGenerateModal, setShowGenerateModal] = useState(false);
  const [recent, setRecent] = useState<RecentReport[]>([]);
  const [tab, setTab] = useState<'generate' | 'templates' | 'schedules'>('generate');
  const queryClient = useQueryClient();

  const { data: scansPage, isLoading: scansLoading, isError: scansError } = useQuery({
    queryKey: ['scans', 'reports-dropdown'],
    queryFn: () => scansApi.list({ limit: 100 }),
  });
  const scans = scansPage?.items ?? [];

  const templates = useQuery({ queryKey: ['report-templates'], queryFn: () => reportsApi.listTemplates() });
  const schedules = useQuery({ queryKey: ['report-schedules'], queryFn: () => reportsApi.listSchedules() });
  const countOf = (q: { data?: unknown[] }) => (q.data ? q.data.length : '-');

  const {
    register,
    handleSubmit,
    formState: { errors },
    watch,
    setValue,
  } = useForm<ReportForm>({
    resolver: zodResolver(reportSchema),
    defaultValues: {
      format: 'pdf',
    },
  });

  const generateMutation = useMutation({
    mutationFn: (data: ReportForm) =>
      reportsApi.generateReport(data.scan_id, data.format, data.template_id || undefined),
    onSuccess: (result, vars) => {
      if (result.download_url) {
        window.open(result.download_url, '_blank');
      }
      const scan = scans.find((s) => String(s.id) === vars.scan_id);
      setRecent((r) => [
        { key: `${Date.now()}`, scan: scan?.target || vars.scan_id, format: vars.format, at: Date.now(), url: result.download_url },
        ...r,
      ]);
      setShowGenerateModal(false);
      queryClient.invalidateQueries({ queryKey: ['reports'] });
    },
  });

  const selectedFormat = watch('format');

  const onSubmit = async (data: ReportForm) => {
    try {
      await generateMutation.mutateAsync(data);
    } catch (error) {
      console.error('Failed to generate report:', error);
    }
  };

  const openGenerate = (format?: 'pdf' | 'html' | 'json') => {
    if (format) setValue('format', format);
    setShowGenerateModal(true);
  };

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Reports']}
        title="Reports"
        icon={FileText}
        subtitle="Generate & manage security reports"
        actions={
          <>
            <Link href="/reports/compliance" className="tz-btn">
              <FileCheck2 /> Compliance packs
            </Link>
            <NeonButton onClick={() => openGenerate()}>
              <Plus className="w-4 h-4 mr-2" />
              Generate Report
            </NeonButton>
          </>
        }
      />

      <div className="tz-strip" aria-label="Reporting summary">
        <StripCell label="Available scans" sub="Eligible as report source">{scansLoading || scansError ? '-' : scans.length}</StripCell>
        <StripCell label="Templates" sub="Stored definitions">{countOf(templates)}</StripCell>
        <StripCell label="Schedules" sub={schedules.data && !schedules.data.executor_enabled ? 'Schedule loop is off' : 'Yours'}>{schedules.data ? schedules.data.schedules.length : '-'}</StripCell>
        <StripCell label="Formats" sub="PDF, HTML, JSON">3</StripCell>
        <StripCell label="Generated this session" sub="Opens in a new tab">{recent.length}</StripCell>
      </div>

      <div className="tz-tabs" role="tablist" aria-label="Report views">
        {(['generate', 'templates', 'schedules'] as const).map((id) => (
          <button key={id} type="button" role="tab" className="tz-tab" aria-selected={tab === id} onClick={() => setTab(id)} style={{ textTransform: 'capitalize' }}>
            {id}
          </button>
        ))}
      </div>

      {tab === 'templates' && <TemplatesPanel />}
      {tab === 'schedules' && <SchedulesPanel scans={scans.map((s) => ({ id: String(s.id), target: s.target }))} />}

      {tab === 'generate' && (
        <>
      <Card title="Report types" icon={LayoutTemplate} sub="Pick a format to generate a report from a scan." bodyClass="">
        <div className="ops-gallery">
          {FORMATS.map((f) => (
            <button key={f.id} type="button" className="ops-tile" onClick={() => openGenerate(f.id)}>
              <span className="ops-tile-head">
                <span className="ops-tile-ico" data-tone={f.tone}>
                  <f.icon />
                </span>
                <h3>{f.label}</h3>
              </span>
              <p>{f.text}</p>
              <span className="ops-tile-foot">
                <Tag>Built-in</Tag>
                <span className="tz-muted" style={{ fontSize: 12 }}>Generate</span>
              </span>
            </button>
          ))}
        </div>
      </Card>

      <section className="tz-card" aria-label="Generated reports">
        <header className="tz-card-head">
          <div>
            <h2 className="tz-card-title">
              <FileDown /> Generated reports
            </h2>
            <p className="tz-card-sub">Reports you generated in this session. Files open in a new tab when ready.</p>
          </div>
        </header>
        {recent.length === 0 ? (
          <EmptyBlock icon={FileText} title="No reports yet" text="Generate a PDF, HTML, or JSON report from a completed scan for handoff.">
            <button type="button" className="tz-btn" data-tone="primary" onClick={() => openGenerate()}>
              <Plus /> Generate report
            </button>
          </EmptyBlock>
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Source scan</th>
                  <th>Format</th>
                  <th>Status</th>
                  <th>Generated</th>
                  <th className="tz-col-act">
                    <span className="sr-only">Download</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {recent.map((r) => (
                  <tr key={r.key}>
                    <td>
                      <div className="tz-cell-title" style={{ maxWidth: 360 }} title={r.scan}>{r.scan}</div>
                    </td>
                    <td>
                      <Tag tone={r.format === 'pdf' ? 'red' : r.format === 'html' ? 'blue' : 'green'}>{r.format.toUpperCase()}</Tag>
                    </td>
                    <td>
                      <StatusDot status={r.url ? 'completed' : 'pending'} label={r.url ? 'Ready' : 'Queued'} />
                    </td>
                    <td>
                      <RelTime value={r.at} />
                    </td>
                    <td className="tz-col-act">
                      {r.url && (
                        <button type="button" className="tz-icon-btn" aria-label="Download report" title="Download" onClick={() => window.open(r.url, '_blank')}>
                          <Download />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
        </>
      )}

      <Drawer
        open={showGenerateModal}
        onClose={() => setShowGenerateModal(false)}
        title="Generate Report"
        sub="Choose a source scan and output format."
        footer={
          <>
            <button type="button" className="tz-btn" onClick={() => setShowGenerateModal(false)}>
              Cancel
            </button>
            <button type="submit" form="report-form" className="tz-btn" data-tone="primary" disabled={generateMutation.isPending}>
              <FileDown /> {generateMutation.isPending ? 'Generating...' : 'Generate'}
            </button>
          </>
        }
      >
        <form id="report-form" onSubmit={handleSubmit(onSubmit)} style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <Field label="Select Scan" error={errors.scan_id?.message}>
            {scansLoading ? (
              <span className="tz-skel" style={{ height: 34, width: '100%' }} />
            ) : (
              <select {...register('scan_id')}>
                <option value="">Select a scan...</option>
                {scans?.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    {scan.target} ({scan.status})
                  </option>
                ))}
              </select>
            )}
          </Field>

          <div className="ops-field">
            <span className="ops-label">Format</span>
            <div className="ops-gallery" style={{ padding: 0, gridTemplateColumns: 'repeat(3, minmax(0, 1fr))' }}>
              {FORMATS.map((f) => (
                <label key={f.id} className="ops-tile" aria-pressed={selectedFormat === f.id} style={{ alignItems: 'center', textAlign: 'center', padding: 12 }}>
                  <input type="radio" {...register('format')} value={f.id} className="sr-only" />
                  <span className="ops-tile-ico" data-tone={f.tone}>
                    <f.icon />
                  </span>
                  <h3 style={{ textTransform: 'uppercase', fontSize: 12.5 }}>{f.id}</h3>
                </label>
              ))}
            </div>
            {errors.format && <span className="ops-err">{errors.format.message}</span>}
          </div>

          <Field label="Template (optional)" error={templates.isError ? errorText(templates.error) : undefined}>
            <select {...register('template_id')}>
              <option value="">None</option>
              {(templates.data || []).map((t) => <option key={t.template_id} value={t.template_id}>{t.name}</option>)}
            </select>
          </Field>

          {generateMutation.isError && (
            <div className="tz-note" data-tone="red" role="alert">
              {errorText(generateMutation.error, 'Report generation failed. Try again.')}
            </div>
          )}
        </form>
      </Drawer>
    </div>
  );
}
