'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditEvidence, AuditRun, platformAuditApi, ReportMeta } from '@/lib/api/platform-audit';
import { downloadBlob } from '@/lib/platform-audit/export';
import { setSelectedRun, useSelectedRun } from '@/lib/platform-audit/selectedRun';
import { useUIStore } from '@/lib/store/uiStore';
import type { TabId } from './Overview';
import { CompletionCard, NewAuditPanel, RunMeta, targetLabel } from './RunLauncher';
import { Badge, canRun, Col, Empty, ErrorBox, KV, PagedList, StatusBadge, usePermissions } from './shared';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');

// ---------------- Evidence Explorer ----------------
export function EvidenceExplorer() {
  const cols: Col<AuditEvidence>[] = [
    { header: 'Type', sort: 'type', cell: (e) => e.type, exportValue: (e) => e.type },
    { header: 'Path', sort: 'path', cell: (e) => <code className="break-all text-xs">{e.path}{e.line_start ? `:${e.line_start}${e.line_end && e.line_end !== e.line_start ? `-${e.line_end}` : ''}` : ''}</code>, exportValue: (e) => `${e.path}${e.line_start ? `:${e.line_start}-${e.line_end ?? e.line_start}` : ''}` },
    { header: 'Owner', cell: (e) => <span className="text-xs">{e.owner_kind}: {e.owner_key}</span>, exportValue: (e) => `${e.owner_kind}:${e.owner_key}` },
    { header: 'Stage', cell: (e) => <span className="text-xs">{e.stage.replace(/_/g, ' ')}</span>, exportValue: (e) => e.stage },
    { header: 'SHA-256', cell: (e) => <span className="text-xs" title={e.sha256 ?? ''}>{e.sha256 ? e.sha256.slice(0, 12) : '-'}</span>, exportValue: (e) => e.sha256 },
    { header: 'Verification', cell: (e) => <StatusBadge value={e.verification_status} />, exportValue: (e) => e.verification_status },
    { header: 'Collected', sort: 'collected_at', cell: (e) => <span className="text-xs">{fmt(e.collected_at)}</span>, exportValue: (e) => e.collected_at },
  ];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">Each record points at a file and line range and carries the SHA-256 of the file at collection time. Source code itself is not stored.</p></GlassCard>
      <PagedList<AuditEvidence>
        queryKey={['pa', 'evidence']}
        fetcher={(p) => platformAuditApi.evidence({ q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, type: p.extra?.type || undefined })}
        columns={cols}
        exportName="evidence"
        defaultSort="path"
        filters={[{ key: 'type', label: 'Type', options: ['route_definition', 'schema_definition', 'migration', 'frontend_page', 'engine_source', 'test_source', 'dependency_manifest', 'deployment_config', 'middleware', 'worker_class', 'agent_class', 'background_task_site', 'error_handler', 'frontend_api_call', 'sql_reference', 'code_location', 'database_driver'].map((t) => ({ value: t, label: t.replace(/_/g, ' ') })) }]}
      />
    </>
  );
}

// ---------------- Audit Runs ----------------
export function RunsView({ go }: { go?: (t: TabId) => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const allowed = has(canRun);
  const [watching, setWatching] = useState<string | null>(null);
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['pa', 'runs'],
    queryFn: () => platformAuditApi.listRuns({ limit: 20 }),
    refetchInterval: (q: any) => (q?.state?.data?.items?.some((r: AuditRun) => r.status === 'queued' || r.status === 'running') ? 2000 : false),
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['pa'] });
  const fail = (m: string) => (e: Error) => toast(e.message || m, 'error');
  const cancel = useMutation({ mutationFn: (id: string) => platformAuditApi.cancelRun(id), onSuccess: refresh, onError: fail('Cancel failed') });
  const retry = useMutation({ mutationFn: (id: string) => platformAuditApi.startRun(id), onSuccess: refresh, onError: fail('Retry failed') });
  if (error) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const items = data?.items ?? [];
  const watched = items.find((r) => r.run_id === watching);
  const finished = watched && !['queued', 'running'].includes(watched.status);
  return (
    <div className="space-y-3">
      <NewAuditPanel onStarted={(r) => setWatching(r.run_id)} />
      {watched && !finished && <GlassCard><p className="text-sm">Audit of <b>{targetLabel(watched)}</b> is {watched.status}. Results appear here the moment it finishes (usually under a minute).</p></GlassCard>}
      {watched && finished && go && <CompletionCard run={watched} go={go} onDismiss={() => setWatching(null)} />}
      {isLoading ? <LoadingSpinner /> : items.length === 0 ? <GlassCard><Empty>No audit runs yet. Choose what to audit above and press Start audit.</Empty></GlassCard> : items.map((r) => (
        <GlassCard key={r.run_id}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <RunMeta run={r} />
              <div className="mt-1"><span className="font-mono text-xs">{r.run_id.slice(0, 8)}</span> <StatusBadge value={r.status} />
                <span className="ml-2 text-xs text-text-secondary">started {fmt(r.started_at ?? r.created_at)}{r.completed_at ? `, finished ${fmt(r.completed_at)}` : ''}</span></div>
              {r.error && <div className="mt-1 text-xs text-red-300">{r.error}</div>}
            </div>
            <div className="space-x-3 text-xs">
              {go && ['completed', 'partially_completed'].includes(r.status) && <button type="button" className="text-accent" onClick={() => { setSelectedRun(r.run_id); go('overview'); }}>View results</button>}
              {(r.status === 'queued' || r.status === 'running') && <button type="button" disabled={!allowed} className="text-amber-300 disabled:opacity-40" onClick={() => cancel.mutate(r.run_id)}>Cancel</button>}
              {['failed', 'cancelled', 'partially_completed'].includes(r.status) && <button type="button" disabled={!allowed} className="text-accent disabled:opacity-40" onClick={() => retry.mutate(r.run_id)}>Retry incomplete stages</button>}
            </div>
          </div>
          <StageList runId={r.run_id} active={r.status === 'running' || r.status === 'queued' || r.run_id === watching} />
        </GlassCard>
      ))}
    </div>
  );
}

function StageList({ runId, active }: { runId: string; active: boolean }) {
  const [open, setOpen] = useState(active);
  const { data } = useQuery({ queryKey: ['pa', 'run', runId], queryFn: () => platformAuditApi.getRun(runId), enabled: open || active, refetchInterval: active ? 2000 : false });
  const stages = data?.stages ?? [];
  const done = stages.filter((s) => s.status === 'completed').length;
  return (
    <div className="mt-2">
      {stages.length > 0 && (
        <div className="mb-1" role="progressbar" aria-valuemin={0} aria-valuemax={stages.length} aria-valuenow={done} aria-label="Stages completed">
          <div className="h-1.5 w-full overflow-hidden rounded bg-veil/10"><div className="h-full bg-accent/70" style={{ width: `${(done / stages.length) * 100}%` }} /></div>
          <span className="text-[11px] text-text-secondary">{done} of {stages.length} stages complete</span>
        </div>
      )}
      <button type="button" className="text-xs text-text-secondary hover:underline" onClick={() => setOpen(!open)}>{open ? 'Hide stages' : 'Show stages'}</button>
      {open && (
        <table className="mt-2 w-full text-xs">
          <thead><tr className="text-left text-text-secondary"><th>Stage</th><th>Status</th><th>Duration</th><th>Items</th><th>Retries</th><th>Error</th></tr></thead>
          <tbody>
            {stages.map((s) => (
              <tr key={s.name} className="border-t border-veil/10">
                <td className="py-1">{s.name.replace(/_/g, ' ')}</td><td><StatusBadge value={s.status} /></td>
                <td>{s.duration_ms != null ? `${s.duration_ms} ms` : '-'}</td><td>{s.item_count}</td><td>{s.retry_count}</td>
                <td className="max-w-xs truncate text-red-300" title={s.error ?? undefined}>{s.error}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

// ---------------- Reports ----------------
export function ReportsView() {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const allowed = has(canRun);
  const [format, setFormat] = useState<'json' | 'pdf' | 'csv'>('pdf');
  const [inventory, setInventory] = useState('apis');
  const selected = useSelectedRun();
  const runs = useQuery({ queryKey: ['pa', 'runs-for-report'], queryFn: () => platformAuditApi.listRuns({ limit: 50 }) });
  const completed = (runs.data?.items ?? []).filter((r) => ['completed', 'partially_completed'].includes(r.status));
  // The report is built from the run shown in the header (or the latest completed run when none was picked).
  const latest = completed.find((r) => r.run_id === selected) ?? completed[0];
  const generate = useMutation({
    mutationFn: () => platformAuditApi.generateReport((latest as AuditRun).run_id, format, format === 'csv' ? inventory : undefined),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['pa', 'reports'] }); toast('Report generated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Report generation failed', 'error'),
  });
  const download = async (r: ReportMeta) => {
    try {
      const blob = await platformAuditApi.downloadReport(r.report_id);
      downloadBlob(blob, `platform-audit-${r.report_id.slice(0, 8)}.${r.format}`, blob.type || 'application/octet-stream');
    } catch (e) {
      toast((e as Error).message || 'Download failed', 'error');
    }
  };
  const cols: Col<ReportMeta>[] = [
    { header: 'Report', cell: (r) => <span className="font-mono text-xs">{r.report_id.slice(0, 8)}</span> },
    { header: 'Format', cell: (r) => <Badge>{r.format.toUpperCase()}</Badge> },
    { header: 'Run', cell: (r) => <span className="font-mono text-xs">{r.run_id.slice(0, 8)}</span> },
    { header: 'Created', cell: (r) => <span className="text-xs">{fmt(r.created_at)}</span> },
    { header: 'SHA-256', cell: (r) => <span className="text-xs" title={r.sha256}>{r.sha256.slice(0, 12)}</span> },
    { header: '', cell: (r) => <button type="button" className="text-xs text-accent hover:underline" onClick={(e) => { e.stopPropagation(); download(r); }}>Download</button> },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-3 text-sm">Generate a report from the audit in view{latest ? <>: <b>{targetLabel(latest)}</b> (<span className="font-mono text-xs">{latest.run_id.slice(0, 8)}</span>)</> : ''}. Reports contain 18 sections built only from recorded audit data and label verified facts separately from inferred findings.</p>
        <div className="flex flex-wrap items-end gap-3">
          <label className="text-xs text-text-secondary">Format
            <select value={format} onChange={(e) => setFormat(e.target.value as typeof format)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
              <option value="pdf">PDF</option><option value="json">JSON (complete)</option><option value="csv">CSV (one inventory)</option>
            </select>
          </label>
          {format === 'csv' && (
            <label className="text-xs text-text-secondary">Inventory
              <select value={inventory} onChange={(e) => setInventory(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1 text-sm">
                {['apis', 'tables', 'findings', 'frontend', 'engines'].map((i) => <option key={i} value={i}>{i}</option>)}
              </select>
            </label>
          )}
          <button type="button" disabled={!allowed || !latest || generate.isPending} onClick={() => generate.mutate()} className="rounded border border-accent/40 px-4 py-1.5 text-sm text-accent disabled:opacity-50">
            {generate.isPending ? 'Generating…' : 'Generate report'}
          </button>
          {!allowed && <span className="text-xs text-text-secondary">requires platform_audit:run</span>}
          {!latest && !runs.isLoading && <span className="text-xs text-text-secondary">no completed run to report on</span>}
        </div>
      </GlassCard>
      <PagedList<ReportMeta> queryKey={['pa', 'reports']} fetcher={(p) => platformAuditApi.reports({ limit: p.limit, offset: p.offset })} columns={cols} searchable={false} emptyHint="No reports generated yet." />
    </div>
  );
}

// ---------------- Configuration ----------------
export function ConfigView() {
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['pa', 'config'], queryFn: () => platformAuditApi.config() });
  if (isLoading) return <LoadingSpinner />;
  if (error || !data) return <ErrorBox error={error} onRetry={() => refetch()} />;
  const yn = (b: boolean) => <Badge tone={b ? 'text-amber-300 border-amber-400/35 bg-amber-500/10' : 'text-emerald-300 border-emerald-400/35 bg-emerald-500/10'}>{b ? 'yes' : 'no'}</Badge>;
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-3 text-xs text-text-secondary">Read-only. These are the effective values enforced by the audit engine. The browser can never choose an arbitrary filesystem location: server folders are limited to operator-approved roots, and git/ZIP targets are fetched into a private temporary folder.</p>
        <dl>
          <KV label="This platform (default target)">{data.scope_root_name} <span className="text-xs text-text-secondary">(source: {data.scope_root_source})</span></KV>
          <KV label="Other targets available">{data.targets ? (['git', 'upload', 'path'] as const).map((t) => <span key={t} className="mr-2"><Badge tone={data.targets!.types[t] ? 'text-emerald-300 border-emerald-400/35 bg-emerald-500/10' : undefined}>{t === 'git' ? 'git repository' : t === 'upload' ? 'ZIP upload' : 'server folder'}: {data.targets!.types[t] ? 'on' : 'off'}</Badge></span>) : '-'}</KV>
          {data.targets && <KV label="Target limits">{`upload ${data.targets.limits.max_upload_mb} MB, unpacked ${data.targets.limits.max_unpacked_mb} MB, clone ${data.targets.limits.max_clone_mb} MB, clone timeout ${data.targets.limits.clone_timeout_s}s`}</KV>}
          {data.targets?.allowed_root_names.length ? <KV label="Allowed server folders">{data.targets.allowed_root_names.join(', ')}</KV> : null}
          {data.targets?.git_hosts_allowlist.length ? <KV label="Allowed git hosts">{data.targets.git_hosts_allowlist.join(', ')}</KV> : null}
          <KV label="Client may supply server paths">{yn(data.client_supplied_paths_accepted)} <span className="text-xs text-text-secondary">(only under allowed roots)</span></KV>
          <KV label="Executes repository code">{yn(data.executes_repository_code)}</KV>
          <KV label="Follows symlinks">{yn(data.follows_symlinks)}</KV>
          <KV label=".env files">{data.skips_env_files ? <Badge tone="text-emerald-300 border-emerald-400/35 bg-emerald-500/10">never opened</Badge> : <Badge tone="text-amber-300 border-amber-400/35 bg-amber-500/10">may be read</Badge>}</KV>
          <KV label="Limits">{Object.entries(data.limits).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${v.toLocaleString()}`).join('; ')}</KV>
          <KV label="Skipped everywhere">{data.skipped_directories.join(', ')}</KV>
          <KV label="Skipped at repo root only">{data.skipped_root_only_directories.join(', ')}</KV>
          <KV label="Review register"><code className="text-xs">{data.review_register_path}</code></KV>
          <KV label="Report formats">{data.report_formats.join(', ')} (CSV inventories: {data.csv_inventories.join(', ')})</KV>
          <KV label="Permissions">{Object.entries(data.permissions).map(([k, v]) => `${k}: ${v}`).join('; ')}</KV>
        </dl>
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Audit stages ({data.stages.length})</h3>
        <ol className="grid list-inside list-decimal gap-1 text-sm md:grid-cols-2">{data.stages.map((s) => <li key={s}>{s.replace(/_/g, ' ')}</li>)}</ol>
      </GlassCard>
    </div>
  );
}
