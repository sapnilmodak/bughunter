'use client';

import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditItem, InventoryKind, platformAuditApi } from '@/lib/api/platform-audit';
import { Badge, Col, Drawer, Empty, ErrorBox, EvidenceList, KV, PagedList, StatusBadge, toneFor } from './shared';
import { TestReports, useTestReports } from './TestReports';

const STATUSES = ['IMPLEMENTED_AND_VERIFIED', 'IMPLEMENTED_UNVERIFIED', 'PARTIALLY_IMPLEMENTED', 'UI_ONLY', 'MOCK_IMPLEMENTATION', 'BROKEN', 'UNUSED', 'MISSING'];

/** Kinds the API exposes under their own path; every other kind goes through /inventory/{kind}. */
const TYPED: Partial<Record<InventoryKind, { list: typeof platformAuditApi.engines; get: typeof platformAuditApi.engine }>> = {
  repository: { list: (p) => platformAuditApi.repositories(p), get: (id) => platformAuditApi.repository(id) },
  backend_service: { list: (p) => platformAuditApi.components(p), get: (id) => platformAuditApi.component(id) },
  engine: { list: (p) => platformAuditApi.engines(p), get: (id) => platformAuditApi.engine(id) },
  test_file: { list: (p) => platformAuditApi.tests(p), get: (id) => platformAuditApi.test(id) },
};

function itemFetcher(kind: InventoryKind) {
  return (p: { q?: string; limit: number; offset: number; sort?: string; desc?: boolean; extra?: Record<string, string> }) => {
    const params = { q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, status: p.extra?.status || undefined };
    return TYPED[kind]?.list(params) ?? platformAuditApi.inventory(kind, params);
  };
}

/** Detail drawer for an inventory item of one kind: data, relationships, findings, evidence. */
export function ItemDrawer({ kind, id, title, onClose }: { kind: InventoryKind; id: string; title: string; onClose: () => void }) {
  const { data, isLoading, error } = useQuery({ queryKey: ['pa', 'item', kind, id], queryFn: () => TYPED[kind]?.get(id) ?? platformAuditApi.inventoryItem(kind, id) });
  return (
    <Drawer title={title} onClose={onClose}>
      {isLoading ? <LoadingSpinner /> : error || !data ? <Empty>Could not load details: {(error as Error | null)?.message || 'no data'}</Empty> : (
        <>
          <dl>
            <KV label="Kind">{data.kind.replace(/_/g, ' ')}</KV>
            <KV label="Status"><StatusBadge value={data.status} /></KV>
            <KV label="Verification"><StatusBadge value={data.verification_status} /></KV>
          </dl>
          <h3 className="mb-1 mt-4 text-sm font-medium">Recorded data</h3>
          <pre className="max-h-64 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(data.data, null, 2)}</pre>
          <h3 className="mb-1 mt-4 text-sm font-medium">Relationships</h3>
          {data.relationships?.length ? <ul className="space-y-1 text-xs">{data.relationships.map((r) => <li key={r.rel_id}><StatusBadge value={r.basis} /> {r.src_key} <span className="text-text-secondary">{r.rel_type.replace(/_/g, ' ')}</span> {r.dst_key}</li>)}</ul> : <Empty>None recorded.</Empty>}
          <h3 className="mb-1 mt-4 text-sm font-medium">Associated findings</h3>
          {data.findings?.length ? <ul className="space-y-1 text-xs">{data.findings.map((f) => <li key={f.finding_id}><Badge>{f.severity}</Badge> {f.title}</li>)}</ul> : <Empty>None attached.</Empty>}
          <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
          <EvidenceList items={data.evidence} />
        </>
      )}
    </Drawer>
  );
}

export function FrontendInventory({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [sel, setSel] = useState<AuditItem | null>(null);
  useEffect(() => { onCrumb(sel?.name ?? null); }, [sel, onCrumb]);
  const cols: Col<AuditItem>[] = [
    { header: 'Module', sort: 'name', cell: (m) => m.name, exportValue: (m) => m.name },
    { header: 'Route', cell: (m) => <code className="text-xs">{m.data.route}</code>, exportValue: (m) => m.data.route },
    { header: 'Source directory', cell: (m) => <span className="text-xs text-text-secondary">{m.data.source_dir}</span>, exportValue: (m) => m.data.source_dir },
    { header: 'API clients', cell: (m) => (m.data.api_clients ?? []).join(', ') || '-', exportValue: (m) => (m.data.api_clients ?? []).join(' ') },
    { header: 'Tests', cell: (m) => (m.data.test_files ?? []).length || 'none', exportValue: (m) => (m.data.test_files ?? []).length },
    { header: 'Status', sort: 'status', cell: (m) => <StatusBadge value={m.status} />, exportValue: (m) => m.status },
  ];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">Status is derived statically. A module is never IMPLEMENTED_AND_VERIFIED here because Phase 0 does not run tests; UI_ONLY means no API client is imported; BROKEN means an imported API client file does not exist. Required permissions and backend/DB links are available per module in the detail panel where discovered.</p></GlassCard>
      <PagedList<AuditItem> queryKey={['pa', 'fe']} fetcher={itemFetcher('frontend_module')} columns={cols} onSelect={setSel} exportName="frontend-modules" defaultSort="name" filters={[{ key: 'status', label: 'Status', options: STATUSES.map((s) => ({ value: s, label: s.replace(/_/g, ' ') })) }]} />
      {sel && <ItemDrawer kind="frontend_module" id={sel.item_id} title={sel.name} onClose={() => setSel(null)} />}
    </>
  );
}

const BACKEND_KINDS: { kind: InventoryKind; label: string }[] = [
  { kind: 'backend_service', label: 'Routers' },
  { kind: 'middleware', label: 'Middleware' },
  { kind: 'worker', label: 'Worker / scheduler classes' },
  { kind: 'background_task_site', label: 'In-process task launch sites' },
  { kind: 'agent', label: 'Agents' },
  { kind: 'error_handler', label: 'Error handlers' },
];

export function BackendInventory({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [kind, setKind] = useState<InventoryKind>('backend_service');
  const [sel, setSel] = useState<AuditItem | null>(null);
  useEffect(() => { onCrumb(sel?.name ?? null); }, [sel, onCrumb]);
  const cols: Col<AuditItem>[] = [
    { header: 'Name', sort: 'name', cell: (m) => m.name, exportValue: (m) => m.name },
    { header: 'Source', cell: (m) => <span className="text-xs text-text-secondary">{m.data.file || m.data.router_file}</span>, exportValue: (m) => m.data.file || m.data.router_file },
    ...(kind === 'backend_service' ? [
      { header: 'Endpoints', cell: (m: AuditItem) => m.data.endpoint_count, exportValue: (m: AuditItem) => m.data.endpoint_count },
      { header: 'Without in-code auth', cell: (m: AuditItem) => (m.data.unauthenticated_endpoints ? <Badge tone={toneFor('INFERRED')}>{m.data.unauthenticated_endpoints}</Badge> : 0), exportValue: (m: AuditItem) => m.data.unauthenticated_endpoints },
      { header: 'Permissions', cell: (m: AuditItem) => <span className="text-xs">{(m.data.permissions ?? []).join(', ') || '-'}</span>, exportValue: (m: AuditItem) => (m.data.permissions ?? []).join(' ') },
    ] : []),
    ...(kind === 'background_task_site' ? [{ header: 'Call sites', cell: (m: AuditItem) => m.data.count, exportValue: (m: AuditItem) => m.data.count }] : []),
    ...(kind === 'error_handler' ? [{ header: 'Handles', cell: (m: AuditItem) => <code className="text-xs">{m.data.handles}</code>, exportValue: (m: AuditItem) => m.data.handles }] : []),
    { header: 'Verification', cell: (m) => <StatusBadge value={m.verification_status} />, exportValue: (m) => m.verification_status },
  ];
  return (
    <>
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">Background work in this codebase runs inside the API process (asyncio tasks); no external queue or worker service was found. Worker and agent counts are by class-name convention and marked INFERRED.</p>
        <nav className="flex flex-wrap gap-2" aria-label="Backend component kinds">
          {BACKEND_KINDS.map((k) => (
            <button key={k.kind} type="button" aria-current={kind === k.kind} onClick={() => { setKind(k.kind); setSel(null); }} className={`rounded-full border px-3 py-1 text-sm ${kind === k.kind ? 'border-accent/50 text-accent' : 'border-veil/15 text-text-secondary'}`}>{k.label}</button>
          ))}
        </nav>
      </GlassCard>
      <PagedList<AuditItem> key={kind} queryKey={['pa', 'be', kind]} fetcher={itemFetcher(kind)} columns={cols} onSelect={setSel} exportName={`backend-${kind}`} defaultSort="name" emptyHint={kind === 'agent' ? 'No agent classes were found in the source.' : 'Nothing discovered.'} />
      {sel && <ItemDrawer kind={kind} id={sel.item_id} title={sel.name} onClose={() => setSel(null)} />}
    </>
  );
}

export function EngineInventory({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [sel, setSel] = useState<AuditItem | null>(null);
  useEffect(() => { onCrumb(sel?.name ?? null); }, [sel, onCrumb]);
  const lib = useQuery({ queryKey: ['pa', 'yaml-lib'], queryFn: () => platformAuditApi.inventory('module_library', { limit: 5 }) });
  const cols: Col<AuditItem>[] = [
    { header: 'Engine / module', sort: 'name', cell: (e) => e.name, exportValue: (e) => e.name },
    { header: 'Category / language', cell: (e) => e.data.category, exportValue: (e) => e.data.category },
    { header: 'Source path', cell: (e) => <span className="text-xs text-text-secondary">{e.data.source_path}</span>, exportValue: (e) => e.data.source_path },
    { header: 'Files', cell: (e) => e.data.source_files ?? e.data.python_files, exportValue: (e) => e.data.source_files ?? e.data.python_files },
    { header: 'LOC', cell: (e) => e.data.lines_of_code, exportValue: (e) => e.data.lines_of_code },
    { header: 'API router', cell: (e) => (e.data.api_router ? 'yes' : '-'), exportValue: (e) => e.data.api_router },
    { header: 'UI', cell: (e) => (e.data.frontend_module ? 'yes' : '-'), exportValue: (e) => e.data.frontend_module },
    { header: 'Test files', cell: (e) => (e.data.test_files ? e.data.test_files : <Badge tone={toneFor('MISSING')}>0</Badge>), exportValue: (e) => e.data.test_files },
    { header: 'Status', cell: (e) => <StatusBadge value={e.status} />, exportValue: (e) => e.status },
  ];
  const l = lib.data?.items?.[0]?.data as any;
  return (
    <>
      <GlassCard>
        <p className="text-xs text-text-secondary">An engine is registered only if its package exists in source. Having a UI or API does not make it functional; none is marked verified because engines were not executed. Runtime status and execution permissions are shown per engine where discovered.</p>
        {l && <p className="mt-2 text-sm">YAML assessment test library: <b>{l.total}</b> definitions in {Object.keys(l.categories).length} categories (<code className="text-xs">{l.source_path}</code>).</p>}
      </GlassCard>
      <PagedList<AuditItem> queryKey={['pa', 'engines']} fetcher={itemFetcher('engine')} columns={cols} onSelect={setSel} exportName="security-engines" defaultSort="name" />
      {sel && <ItemDrawer kind="engine" id={sel.item_id} title={sel.name} onClose={() => setSel(null)} />}
    </>
  );
}

export function TestCoverage() {
  const sum = useQuery({ queryKey: ['pa', 'summary'], queryFn: () => platformAuditApi.summary() });
  const engines = useQuery({ queryKey: ['pa', 'engines-all'], queryFn: () => platformAuditApi.engines({ limit: 500 }) });
  const [sel, setSel] = useState<AuditItem | null>(null);
  const cols: Col<AuditItem>[] = [
    { header: 'Test file', sort: 'name', cell: (t) => <code className="text-xs">{t.name}</code>, exportValue: (t) => t.name },
    { header: 'Framework', cell: (t) => t.data.framework, exportValue: (t) => t.data.framework },
    { header: 'Cases', cell: (t) => t.data.test_count, exportValue: (t) => t.data.test_count },
    { header: 'Statically skipped', cell: (t) => t.data.statically_skipped, exportValue: (t) => t.data.statically_skipped },
    { header: 'Result', cell: () => <Badge>not executed</Badge>, exportValue: () => 'not_executed' },
  ];
  const s = sum.data;
  const runId = s?.run_id;
  const latest = useTestReports(runId).data?.items?.[0]?.totals;
  const without = (engines.data?.items ?? []).filter((e) => !e.data.test_files);
  return (
    <div className="space-y-3">
      <GlassCard>
        {sum.isLoading ? <LoadingSpinner size="sm" /> : sum.error ? <ErrorBox error={sum.error} onRetry={() => sum.refetch()} /> : (
          <dl className="grid grid-cols-2 gap-x-6 md:grid-cols-4">
            <KV label="Test files">{s?.test_files}</KV>
            <KV label="Test cases found">{s?.tests_discovered}</KV>
            <KV label="Skipped (static)">{s?.tests_statically_skipped}</KV>
            <KV label="Passing / failing">{latest ? `${latest.passed} / ${latest.failed + latest.errors} (uploaded report)` : 'unknown (no report)'}</KV>
          </dl>
        )}
        <p className="mt-2 text-xs text-text-secondary">The counts above come from static discovery: the platform never runs repository code, so pass/fail is known only from a test report you upload below. Engines are matched to tests by the tests/&lt;engine&gt;/ directory convention only.</p>
      </GlassCard>
      {runId && <TestReports key={runId} runId={runId} />}
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Engines with no tests/&lt;engine&gt;/ files ({without.length})</h3>
        {engines.isLoading ? <LoadingSpinner size="sm" /> : without.length ? <p className="text-sm">{without.map((e) => e.name).join(', ')}</p> : <Empty>Every engine has a matching test directory.</Empty>}
      </GlassCard>
      <PagedList<AuditItem> queryKey={['pa', 'tests']} fetcher={itemFetcher('test_file')} columns={cols} onSelect={setSel} exportName="test-inventory" defaultSort="name" />
      {sel && <ItemDrawer kind="test_file" id={sel.item_id} title={sel.name} onClose={() => setSel(null)} />}
    </div>
  );
}

/** Repositories discovered by the audit in view (GET /platform-audit/repositories). */
export function RepositoryInventory({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [sel, setSel] = useState<AuditItem | null>(null);
  useEffect(() => { onCrumb(sel?.name ?? null); }, [sel, onCrumb]);
  const cols: Col<AuditItem>[] = [
    { header: 'Repository', sort: 'name', cell: (r) => r.name, exportValue: (r) => r.name },
    { header: 'Key', cell: (r) => <code className="break-all text-xs">{r.key}</code>, exportValue: (r) => r.key },
    { header: 'Status', sort: 'status', cell: (r) => <StatusBadge value={r.status} />, exportValue: (r) => r.status },
    { header: 'Verification', cell: (r) => <StatusBadge value={r.verification_status} />, exportValue: (r) => r.verification_status },
  ];
  return (
    <>
      <GlassCard><p className="text-xs text-text-secondary">The repository records of the audit in view. Open one for its recorded data, relationships, findings and evidence.</p></GlassCard>
      <PagedList<AuditItem> queryKey={['pa', 'repositories']} fetcher={itemFetcher('repository')} columns={cols} onSelect={setSel} exportName="repositories" defaultSort="name" emptyHint="No repository record in this audit." />
      {sel && <ItemDrawer kind="repository" id={sel.item_id} title={sel.name} onClose={() => setSel(null)} />}
    </>
  );
}
