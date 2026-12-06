'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { exportApi, ExportHistory } from '@/lib/api/export';
import { Braces, Download, FileDown, FileSpreadsheet, FileText, History, Package, RefreshCw } from 'lucide-react';
import { Card, EmptyBlock, RelTime, SkeletonRows, StatusDot, StripCell, Tag } from '@/components/features/scans/TriageKit';
import { Drawer, ErrorNote } from '../_ops/ops';
import { findingsApi } from '@/lib/api/findings';
import { QueryError, useGate } from '@/components/features/findings/workflow/shared';
import { useUIStore } from '@/lib/store/uiStore';
import { errorText } from '@/lib/findings/workflow';
import { formatDate } from '@/lib/utils/formatters';

function formatIcon(format: string) {
  const f = (format || '').toLowerCase();
  if (f.includes('csv') || f.includes('xls')) return { Icon: FileSpreadsheet, tone: 'green' };
  if (f.includes('json') || f.includes('xml') || f.includes('sarif')) return { Icon: Braces, tone: 'blue' };
  if (f.includes('pdf')) return { Icon: FileText, tone: 'red' };
  return { Icon: Package, tone: 'amber' };
}

export default function ExportPage() {
  const addToast = useUIStore((s) => s.addToast);
  const noExport = useGate('findings:export');
  const [downloading, setDownloading] = useState('');
  const [jobId, setJobId] = useState<string | null>(null);
  const [entity, setEntity] = useState('scans');
  const [jobFormat, setJobFormat] = useState('json');

  const { data: formats, isLoading: formatsLoading, error: formatsError, refetch: refetchFormats } = useQuery({
    queryKey: ['export-formats'],
    queryFn: () => exportApi.getFormats(),
  });

  const { data: history, isLoading: historyLoading, error: historyError, refetch: refetchHistory } = useQuery({
    queryKey: ['export-history'],
    queryFn: () => exportApi.getHistory(),
    // Poll only while a job is still being processed.
    refetchInterval: (q) => (q.state.data?.some((r) => ['pending', 'processing'].includes(r.status)) ? 3000 : false),
  });

  const job = useQuery({
    queryKey: ['export-status', jobId],
    queryFn: () => exportApi.getStatus(jobId!),
    enabled: Boolean(jobId),
    // Poll only while the job could still change.
    refetchInterval: (q) => (q.state.data && ['pending', 'processing', 'running'].includes(q.state.data.status) ? 5000 : false),
  });

  const rows: ExportHistory[] = history || [];
  const unknown = historyLoading || Boolean(historyError);
  const countOf = (status: string) => rows.filter((r) => String(r.status).toLowerCase() === status).length;

  const downloadFindings = async (format: 'csv' | 'json' | 'xlsx') => {
    setDownloading(format);
    try {
      const blob = await findingsApi.export(format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `findings_export_${Date.now()}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      addToast('Findings exported.', 'success');
    } catch (error) {
      addToast(errorText(error, 'Export failed.'), 'error');
    } finally {
      setDownloading('');
    }
  };

  const entityFormats: string[] = formats?.[entity] || [];
  const chosenFormat = entityFormats.includes(jobFormat) ? jobFormat : entityFormats[0] || '';
  // The server requires findings:export for findings jobs.
  const createBlocked = entity === 'findings' ? noExport : '';

  const createJob = useMutation({
    mutationFn: () => exportApi.customExport({ entity_type: entity, format: chosenFormat }),
    onSuccess: () => {
      addToast('Export job created.', 'success');
      void refetchHistory();
    },
    onError: (e) => addToast(errorText(e, 'Could not create the export.'), 'error'),
  });

  const downloadJob = async (item: ExportHistory) => {
    try {
      const blob = await exportApi.download(item.export_id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${item.entity_type}-export-${item.export_id.slice(0, 8)}.${item.format === 'excel' ? 'xlsx' : item.format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      addToast(errorText(error, 'Download failed. The file may have expired.'), 'error');
    }
  };

  return (
    <div className="console-stack">
      <ConsoleHeader crumbs={['Console', 'Export']} title="Export" icon={FileDown} subtitle="Export data in various formats" />

      <div className="tz-strip" aria-label="Export summary">
        <StripCell label="Export jobs" sub="Yours, most recent 200">{unknown ? '-' : rows.length}</StripCell>
        <StripCell label="Pending">{unknown ? '-' : countOf('pending')}</StripCell>
        <StripCell label="Completed">{unknown ? '-' : countOf('completed')}</StripCell>
        <StripCell label="Failed">{unknown ? '-' : countOf('failed')}</StripCell>
      </div>

      <Card title="Download findings now" icon={Download} sub="Generated immediately for all findings you can see.">
        <div className="tz-group">
          {(['csv', 'json', 'xlsx'] as const).map((f) => (
            <button key={f} type="button" className="tz-btn" onClick={() => void downloadFindings(f)} disabled={Boolean(downloading) || Boolean(noExport)} title={noExport || undefined}>
              <FileDown /> {downloading === f ? 'Preparing...' : f.toUpperCase()}
            </button>
          ))}
        </div>
      </Card>

      <Card title="New export job" icon={FileDown} sub="Processed in the background. Download it from the history below; files are kept for 7 days.">
        <div className="tz-group">
          <select aria-label="Data to export" value={entity} onChange={(e) => setEntity(e.target.value)}>
            {Object.keys(formats || {}).map((name) => <option key={name} value={name}>{name.replace(/_/g, ' ')}</option>)}
          </select>
          <select aria-label="Export format" value={chosenFormat} onChange={(e) => setJobFormat(e.target.value)}>
            {entityFormats.map((f) => <option key={f} value={f}>{f.toUpperCase()}</option>)}
          </select>
          <button type="button" className="tz-btn" data-tone="primary" onClick={() => createJob.mutate()} disabled={!chosenFormat || createJob.isPending || Boolean(createBlocked)} title={createBlocked || undefined}>
            <FileDown /> {createJob.isPending ? 'Creating...' : 'Create export'}
          </button>
        </div>
      </Card>

      <Card title="Available formats" icon={Package} sub="What the export job API accepts, per entity type." bodyClass="">
        {formatsError ? (
          <ErrorNote message={errorText(formatsError, 'Could not load export formats.')} onRetry={() => void refetchFormats()} />
        ) : formatsLoading ? (
          <div className="tz-card-body" aria-busy><span className="tz-skel" style={{ width: '60%' }} /></div>
        ) : Object.keys(formats || {}).length === 0 ? (
          <EmptyBlock icon={FileDown} title="No export formats" text="This instance does not advertise any export formats." />
        ) : (
          <div className="ops-gallery">
            {Object.entries(formats || {}).map(([entity, list]) => {
              const { Icon, tone } = formatIcon(list[0] || '');
              return (
                <div key={entity} className="ops-tile" data-static="true">
                  <span className="ops-tile-head">
                    <span className="ops-tile-ico" data-tone={tone}>
                      <Icon />
                    </span>
                    <h3>{entity.replace(/_/g, ' ')}</h3>
                  </span>
                  <span className="ops-tile-foot" style={{ flexWrap: 'wrap' }}>
                    {list.map((f) => <Tag key={f}>{f.toUpperCase()}</Tag>)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <section className="tz-card" aria-label="Export history">
        <header className="tz-card-head">
          <div>
            <h2 className="tz-card-title">
              <History /> Export history
            </h2>
            <p className="tz-card-sub">Your export jobs. Only you can download them.</p>
          </div>
          <button type="button" className="tz-btn" onClick={() => void refetchHistory()}>
            <RefreshCw /> Refresh
          </button>
        </header>
        {historyError ? (
          <QueryError title="Unable to load export history" error={historyError} onRetry={() => void refetchHistory()} />
        ) : !historyLoading && rows.length === 0 ? (
          <EmptyBlock icon={History} title="No export jobs" />
        ) : (
          <div className="tz-scroll">
            <table className="tz-table ops-table">
              <thead>
                <tr>
                  <th>Export ID</th>
                  <th>Data</th>
                  <th>Format</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th className="tz-col-act">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              {historyLoading ? (
                <SkeletonRows rows={6} cols={6} />
              ) : (
                <tbody>
                  {rows.map((item) => (
                    <tr key={item.export_id}>
                      <td>
                        <code className="tz-mono tz-muted" title={item.export_id}>
                          {item.export_id.substring(0, 8)}...
                        </code>
                      </td>
                      <td>{item.entity_type}</td>
                      <td>
                        <Tag>{String(item.format).toUpperCase()}</Tag>
                      </td>
                      <td>
                        <StatusDot status={item.status} />
                      </td>
                      <td>
                        <RelTime value={item.created_at} seconds />
                      </td>
                      <td className="tz-col-act">
                        <span className="tz-group" style={{ flexWrap: 'nowrap', justifyContent: 'flex-end' }}>
                          {item.status === 'completed' && (
                            <button type="button" className="tz-btn" onClick={() => void downloadJob(item)}>
                              <Download /> Download
                            </button>
                          )}
                          <button type="button" className="tz-btn" onClick={() => setJobId(item.export_id)}>
                            Status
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
      </section>

      <Drawer
        open={Boolean(jobId)}
        onClose={() => setJobId(null)}
        title="Export job status"
        footer={
          <button type="button" className="tz-btn" onClick={() => void job.refetch()} disabled={job.isFetching}>
            <RefreshCw /> {job.isFetching ? 'Checking...' : 'Check again'}
          </button>
        }
      >
        {job.isError ? (
          <QueryError title="Unable to read this job" error={job.error} onRetry={() => void job.refetch()} />
        ) : !job.data ? (
          <span className="tz-skel" style={{ width: '60%' }} />
        ) : (
          <dl className="tz-kv">
            <dt>Id</dt>
            <dd className="tz-mono">{job.data.export_id}</dd>
            <dt>Status</dt>
            <dd><StatusDot status={job.data.status} /></dd>
            <dt>Progress</dt>
            <dd>{typeof job.data.progress === 'number' ? `${job.data.progress}%` : 'Not reported'}</dd>
            <dt>Created</dt>
            <dd>{formatDate(job.data.created_at * 1000, 'PPpp')}</dd>
            <dt>Completed</dt>
            <dd>{job.data.completed_at ? formatDate(job.data.completed_at * 1000, 'PPpp') : 'Not completed'}</dd>
            <dt>File</dt>
            <dd>
              {job.data.status === 'completed' ? (
                <button type="button" className="tz-btn" onClick={() => { const item = rows.find((r) => r.export_id === job.data!.export_id); if (item) void downloadJob(item); }}>
                  <Download /> Download
                </button>
              ) : (
                <span className="tz-muted">{job.data.status === 'failed' ? 'No file: the job failed. Create a new export.' : 'Not ready yet.'}</span>
              )}
            </dd>
          </dl>
        )}
      </Drawer>
    </div>
  );
}
