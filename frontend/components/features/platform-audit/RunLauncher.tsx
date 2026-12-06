'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditRun, platformAuditApi, RunTargetInput, TargetType } from '@/lib/api/platform-audit';
import { setSelectedRun, useSelectedRun } from '@/lib/platform-audit/selectedRun';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, canManage, canRun, StatusBadge, usePermissions } from './shared';
import type { TabId } from './Overview';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');

export const TARGET_LABEL: Record<TargetType, string> = { self: 'This platform', git: 'Git repository', upload: 'Uploaded ZIP', path: 'Server folder' };

/** "name (Git repository)" - what a run audited, in words. */
export function targetLabel(r: Pick<AuditRun, 'scope_root' | 'target_type'>): string {
  return `${r.scope_root || 'unknown'} (${TARGET_LABEL[r.target_type ?? 'self']})`;
}

/** The run every screen below is showing. Switching it re-reads every view from that run. */
export function RunScopeBar() {
  const selected = useSelectedRun();
  const runs = useQuery({ queryKey: ['pa', 'runs', 'scope-bar'], queryFn: () => platformAuditApi.listRuns({ limit: 50 }), refetchInterval: 15000 });
  const done = (runs.data?.items ?? []).filter((r) => r.status === 'completed' || r.status === 'partially_completed');
  const latest = done[0];
  const viewing = done.find((r) => r.run_id === selected) ?? latest;
  if (!done.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded border border-veil/10 px-3 py-2 text-sm" aria-label="Audit run in view">
      <label className="text-text-secondary">Viewing audit of
        <select aria-label="Audit run in view" value={selected ?? ''} onChange={(e) => setSelectedRun(e.target.value || undefined)} className="ml-2 max-w-[28rem] rounded border border-veil/15 bg-transparent px-2 py-1">
          <option value="">Latest completed{latest ? ` - ${targetLabel(latest)}` : ''}</option>
          {done.map((r) => <option key={r.run_id} value={r.run_id}>{targetLabel(r)} - {fmt(r.completed_at ?? r.created_at)}{r.status === 'partially_completed' ? ' (partial)' : ''}</option>)}
        </select>
      </label>
      {viewing && <span className="text-xs text-text-secondary">run <span className="font-mono">{viewing.run_id.slice(0, 8)}</span>{viewing.target_branch ? `, branch ${viewing.target_branch}` : ''}. Every tab shows this run only.</span>}
    </div>
  );
}

type Mode = TargetType;

/** Pick what to audit and start it. Everything the server will refuse is explained here instead of silently disabled. */
export function NewAuditPanel({ onStarted }: { onStarted: (run: AuditRun) => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has, loading } = usePermissions();
  const cfg = useQuery({ queryKey: ['pa', 'config'], queryFn: () => platformAuditApi.config() });
  const [mode, setMode] = useState<Mode>('self');
  const [url, setUrl] = useState('');
  const [ref, setRef] = useState('');
  const [path, setPath] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const caps = cfg.data?.targets;
  const canRunAudit = has(canRun);
  const maxMb = caps?.limits.max_upload_mb ?? 100;

  const unavailable = (m: Mode): string | null => {
    if (m === 'self') return null;
    if (!has(canManage)) return 'Needs the platform_audit:manage permission (the Admin role has it).';
    if (caps && !caps.types[m]) return m === 'git' ? 'git is not installed on the server.' : m === 'path' ? 'Server folders are off: an operator must set PLATFORM_AUDIT_ALLOWED_ROOTS.' : 'Unavailable.';
    return null;
  };
  const problem = ((): string | null => {
    if (mode === 'git') return !/^https:\/\/[^\s/]+\/\S+/i.test(url.trim()) ? 'Enter a public https:// repository URL, for example https://github.com/org/repo' : null;
    if (mode === 'upload') return !file ? 'Choose a .zip of the project folder' : !file.name.toLowerCase().endsWith('.zip') ? 'Only .zip files are supported' : file.size > maxMb * 1024 * 1024 ? `The file is larger than ${maxMb} MB` : null;
    if (mode === 'path') return !path.trim() ? `Enter a folder under one of the allowed roots${caps?.allowed_root_names.length ? ` (${caps.allowed_root_names.join(', ')})` : ''}` : null;
    return null;
  })();

  const start = useMutation({
    mutationFn: async () => {
      setProgress(null);
      const target: RunTargetInput | undefined = mode === 'git' ? { type: 'git', url: url.trim(), ref: ref.trim() || undefined } : mode === 'path' ? { type: 'path', path: path.trim() } : undefined;
      const run = mode === 'upload' ? await platformAuditApi.uploadRun(file as File, setProgress) : await platformAuditApi.createRun(target);
      return platformAuditApi.startRun(run.run_id);
    },
    onSuccess: (run) => { qc.invalidateQueries({ queryKey: ['pa', 'runs'] }); toast('Audit started', 'success'); onStarted(run); },
    onError: (e: Error) => toast(e.message || 'Failed to start audit', 'error'),
    onSettled: () => setProgress(null),
  });
  const blocked = loading ? null : !canRunAudit ? 'Starting an audit needs the platform_audit:run permission. Ask an administrator to grant it (the Admin role has it).' : unavailable(mode);
  const tabs: Mode[] = ['self', 'git', 'upload', 'path'];

  return (
    <GlassCard>
      <h3 className="mb-2 text-sm font-medium">New audit</h3>
      <div role="tablist" aria-label="What to audit" className="mb-3 flex flex-wrap gap-2">
        {tabs.map((m) => (
          <button key={m} role="tab" type="button" aria-selected={mode === m} onClick={() => setMode(m)} title={unavailable(m) ?? undefined}
            className={`rounded-full border px-3 py-1 text-sm ${mode === m ? 'border-accent/50 text-accent' : 'border-veil/15 text-text-secondary'} ${unavailable(m) ? 'opacity-60' : ''}`}>
            {TARGET_LABEL[m]}
          </button>
        ))}
      </div>
      {mode === 'self' && <p className="mb-3 text-xs text-text-secondary">Audits this platform&apos;s own repository: deepest analysis (routers, permissions, engines, frontend modules).</p>}
      {mode === 'git' && (
        <div className="mb-3 space-y-2 text-sm">
          <p className="text-xs text-text-secondary">Shallow-clones a <b>public</b> repository (no credentials, https only) into a private temporary folder, audits it statically, then deletes it. Nothing in it is ever run.</p>
          <input aria-label="Repository URL" placeholder="https://github.com/org/repo" value={url} onChange={(e) => setUrl(e.target.value)} className="w-full rounded border border-veil/15 bg-transparent px-3 py-1.5" />
          <input aria-label="Branch or tag" placeholder="Branch or tag (optional, default branch if empty)" value={ref} onChange={(e) => setRef(e.target.value)} className="w-full rounded border border-veil/15 bg-transparent px-3 py-1.5" />
        </div>
      )}
      {mode === 'upload' && (
        <div className="mb-3 space-y-2 text-sm">
          <p className="text-xs text-text-secondary">Works for projects on your own computer: zip the project folder and choose it here (limit {maxMb} MB; node_modules, .git, .venv and .env files are skipped). The archive is unpacked safely, audited statically and deleted after the run.</p>
          <input aria-label="Project ZIP" type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files?.[0] ?? null)} className="block w-full text-xs" />
          {progress !== null && <div role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={progress} className="h-1.5 w-full overflow-hidden rounded bg-veil/10"><div className="h-full bg-accent/70" style={{ width: `${progress}%` }} /></div>}
        </div>
      )}
      {mode === 'path' && (
        <div className="mb-3 space-y-2 text-sm">
          <p className="text-xs text-text-secondary">A folder on the API server, only under the operator-approved roots{caps?.allowed_root_names.length ? <>: <b>{caps.allowed_root_names.join(', ')}</b></> : ''}. The browser never chooses an arbitrary location.</p>
          <input aria-label="Folder path" placeholder="Absolute folder path on the server" value={path} onChange={(e) => setPath(e.target.value)} className="w-full rounded border border-veil/15 bg-transparent px-3 py-1.5" />
        </div>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={!!blocked || !!problem || start.isPending || loading} onClick={() => start.mutate()} className="rounded border border-accent/40 px-4 py-2 text-sm text-accent disabled:opacity-50">
          {start.isPending ? (mode === 'upload' && progress !== null && progress < 100 ? `Uploading ${progress}%` : 'Starting…') : 'Start audit'}
        </button>
        {loading ? <LoadingSpinner size="sm" /> : blocked ? <span className="text-xs text-amber-300">{blocked}</span> : problem ? <span className="text-xs text-text-secondary">{problem}</span> : null}
      </div>
    </GlassCard>
  );
}

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

/** Shown the moment a run the user started finishes: what it found and where to look next. */
export function CompletionCard({ run, go, onDismiss }: { run: AuditRun; go: (t: TabId) => void; onDismiss: () => void }) {
  const ok = run.status === 'completed' || run.status === 'partially_completed';
  const { data: s, isLoading } = useQuery({ queryKey: ['pa', 'summary', 'completion', run.run_id], queryFn: () => platformAuditApi.summary(run.run_id), enabled: ok });
  const open = (tab: TabId) => { setSelectedRun(run.run_id); go(tab); };
  const sev = (o?: Record<string, number>) => SEV_ORDER.filter((k) => o?.[k]).map((k) => `${o![k]} ${k}`).join(', ') || 'none';
  if (!ok) {
    return (
      <div role="alert" className="rounded border border-red-400/35 bg-red-500/10 p-3 text-sm text-red-300">
        Audit of {targetLabel(run)} {run.status === 'cancelled' ? 'was cancelled' : 'failed'}{run.error ? `: ${run.error}` : '.'}
        <button type="button" className="ml-3 underline" onClick={onDismiss}>Dismiss</button>
      </div>
    );
  }
  return (
    <div role="status" className="rounded border border-emerald-400/35 bg-emerald-500/10 p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <b className="text-emerald-300">Audit complete: {targetLabel(run)}{run.status === 'partially_completed' ? ' (some stages failed)' : ''}</b>
        <button type="button" className="text-xs text-text-secondary underline" onClick={onDismiss}>Dismiss</button>
      </div>
      {isLoading || !s ? <LoadingSpinner size="sm" /> : (
        <>
          <p className="mt-1 text-text-secondary">
            Found {s.api_endpoints} API endpoints, {s.database_tables} database tables, {s.frontend_modules} frontend modules, {s.dependencies} dependencies and {s.tests_discovered} tests.
            {' '}Open security findings: {sev(s.open_findings_by_severity)}. Open technical debt: {sev(s.open_technical_debt_by_severity)}.
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <button type="button" className="rounded border border-accent/40 px-3 py-1 text-accent" onClick={() => open('overview')}>View results</button>
            <button type="button" className="rounded border border-veil/20 px-3 py-1" onClick={() => open('security')}>Security findings</button>
            <button type="button" className="rounded border border-veil/20 px-3 py-1" onClick={() => open('debt')}>Technical debt</button>
            <button type="button" className="rounded border border-veil/20 px-3 py-1" onClick={() => open('apis')}>API Explorer</button>
            <Link href="/intelligence#ingestion" className="rounded border border-veil/20 px-3 py-1" title="Adds this audit's findings to the unified inventory in Intelligence Core">Send findings to Intelligence Core</Link>
          </div>
        </>
      )}
    </div>
  );
}

/** Small summary of where a finished run's data is, used on every run card. */
export function RunMeta({ run }: { run: AuditRun }) {
  const selected = useSelectedRun();
  return (
    <>
      <Badge>{TARGET_LABEL[run.target_type ?? 'self']}</Badge> <b className="text-sm">{run.scope_root}</b>
      {run.target_branch && <span className="ml-1 text-xs text-text-secondary">@{run.target_branch}</span>}
      {run.target_type === 'git' && run.target_ref && <span className="ml-2 break-all text-xs text-text-secondary">{run.target_ref}</span>}
      {selected === run.run_id && <span className="ml-2"><StatusBadge value="CURRENT" /></span>}
    </>
  );
}
