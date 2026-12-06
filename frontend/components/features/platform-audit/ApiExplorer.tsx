'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { ApiCheckResult, AuditApi, platformAuditApi } from '@/lib/api/platform-audit';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, canRun, Col, Drawer, Empty, EvidenceList, KV, PagedList, StatusBadge, toneFor, usePermissions } from './shared';

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'WEBSOCKET'];

export function ApiExplorer({ onCrumb }: { onCrumb: (c: string | null) => void }) {
  const [sel, setSel] = useState<AuditApi | null>(null);
  useEffect(() => { onCrumb(sel ? `${sel.method} ${sel.path}` : null); }, [sel, onCrumb]);
  const cols: Col<AuditApi>[] = [
    { header: 'Method', sort: 'method', cell: (a) => <Badge>{a.method}</Badge>, exportValue: (a) => a.method },
    { header: 'Endpoint', sort: 'path', cell: (a) => <code className="text-xs">{a.path}</code>, exportValue: (a) => a.path },
    { header: 'Authentication', sort: 'auth_required', cell: (a) => (a.auth_required ? <Badge tone={toneFor('COMPLETED')}>{a.permission ?? a.data?.auth_mechanism ?? 'yes'}</Badge> : <Badge tone={toneFor('INFERRED')}>none in code</Badge>), exportValue: (a) => (a.auth_required ? a.permission || a.data?.auth_mechanism || 'yes' : 'none') },
    { header: 'Validation', cell: (a) => <span className="text-xs">{(a.data?.validation || '').replace(/_/g, ' ')}</span>, exportValue: (a) => a.data?.validation },
    { header: 'Tests', cell: (a) => <span className="text-xs">{a.data?.test_references?.count ? `${a.data.test_references.count} file(s)` : 'none found'}</span>, exportValue: (a) => a.data?.test_references?.count ?? 0 },
    { header: 'Source', sort: 'router_file', cell: (a) => <span className="text-xs text-text-secondary">{a.router_file.split('/').pop()}::{a.handler}</span>, exportValue: (a) => `${a.router_file}::${a.handler}` },
  ];
  return (
    <>
      <PagedList<AuditApi>
        queryKey={['pa', 'apis']}
        fetcher={(p) => platformAuditApi.apis({ q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, method: p.extra?.method || undefined, auth_required: p.extra?.auth === '' || p.extra?.auth === undefined ? undefined : p.extra.auth === 'yes' })}
        columns={cols}
        onSelect={setSel}
        exportName="api-inventory"
        defaultSort="path"
        filters={[
          { key: 'method', label: 'Method', options: METHODS.map((m) => ({ value: m, label: m })) },
          { key: 'auth', label: 'In-code auth', options: [{ value: 'yes', label: 'declared' }, { value: 'no', label: 'none detected' }] },
        ]}
      />
      {sel && <ApiDetail id={sel.api_id} onClose={() => setSel(null)} />}
    </>
  );
}

function ApiDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const { data: a, isLoading } = useQuery({ queryKey: ['pa', 'api', id], queryFn: () => platformAuditApi.getApi(id) });
  const [result, setResult] = useState<ApiCheckResult | null>(null);
  const check = useMutation({ mutationFn: () => platformAuditApi.checkApi(id), onSuccess: setResult, onError: (e: Error) => toast(e.message || 'Check failed', 'error') });
  if (isLoading || !a) return <Drawer title="API endpoint" onClose={onClose}><LoadingSpinner /></Drawer>;
  const d = a.data || {};
  const params = d.request_schema?.params ?? [];
  return (
    <Drawer title={`${a.method} ${a.path}`} onClose={onClose}>
      <dl>
        <KV label="Router / handler"><code className="text-xs">{a.router_file}::{a.handler}</code></KV>
        <KV label="API version">{/^\/api\/(v\d+)/.exec(a.path)?.[1] ?? 'unversioned'}</KV>
        <KV label="Authentication">{a.auth_required ? `${d.auth_mechanism ?? 'yes'}` : 'none detected in code'}</KV>
        <KV label="Permission">{a.permission ?? '-'}</KV>
        <KV label="Validation"><StatusBadge value={d.validation} /></KV>
        <KV label="Response model">{d.response_model ? <code className="text-xs">{d.response_model}</code> : 'none declared'}</KV>
        <KV label="Error codes">declared {(d.documented_error_codes ?? []).join(', ') || '-'}; raised in handler {(d.raised_error_codes ?? []).join(', ') || '-'}</KV>
      </dl>
      <h3 className="mb-1 mt-4 text-sm font-medium">Request schema</h3>
      {d.request_schema?.body_model && <p className="text-xs">Body: <code>{d.request_schema.body_model}</code> ({d.request_schema.body_fields.join(', ') || 'no fields parsed'})</p>}
      {params.length ? <ul className="text-xs">{params.map((p) => <li key={p.name}><code>{p.name}</code> <span className="text-text-secondary">{p.in}{p.type ? `: ${p.type}` : ''}</span></li>)}</ul> : !d.request_schema?.body_model && <Empty>No client-supplied parameters.</Empty>}
      <h3 className="mb-1 mt-4 text-sm font-medium">Database dependencies</h3>
      {a.database_dependencies?.length ? <ul className="text-xs">{a.database_dependencies.map((x) => <li key={x.table}><code>{x.table}</code> <StatusBadge value={x.basis} /></li>)}</ul> : <Empty>None found by SQL/import analysis.</Empty>}
      <p className="text-[11px] text-text-secondary">Router-level and inferred from SQL text in the router and the service modules it imports.</p>
      <h3 className="mb-1 mt-4 text-sm font-medium">Frontend consumers</h3>
      {d.frontend_consumers?.length ? <ul className="text-xs">{d.frontend_consumers.map((c, i) => <li key={i}><code>{c.client}:{c.line}</code></li>)}</ul> : <Empty>No apiClient call matched this route.</Empty>}
      {a.frontend_modules?.length ? <p className="mt-1 text-xs">Used by modules: {a.frontend_modules.join(', ')}</p> : null}
      <h3 className="mb-1 mt-4 text-sm font-medium">Test references</h3>
      {d.test_references?.count ? <ul className="text-xs">{d.test_references.files.map((f) => <li key={f}><code>{f}</code></li>)}</ul> : <Empty>No test file mentions this route.</Empty>}
      <p className="text-[11px] text-text-secondary">{d.test_references?.note}</p>

      <h3 className="mb-1 mt-4 text-sm font-medium">Controlled check</h3>
      <p className="mb-2 text-xs text-text-secondary">Sends two GET requests in-process (one anonymous, one with your credentials). Never calls mutating endpoints; returns status codes, timings and key names only.</p>
      <button type="button" disabled={!has(canRun) || check.isPending || a.method !== 'GET'} onClick={() => check.mutate()} className="rounded border border-accent/40 px-3 py-1.5 text-sm text-accent disabled:opacity-40" title={!has(canRun) ? 'Requires platform_audit:run' : a.method !== 'GET' ? 'Only GET endpoints can be checked' : undefined}>
        {check.isPending ? 'Checking…' : 'Run check'}
      </button>
      {!has(canRun) && <span className="ml-2 text-xs text-text-secondary">requires platform_audit:run</span>}
      {result && (
        <div className="mt-3 rounded border border-veil/15 p-3 text-xs" aria-live="polite">
          {!result.eligible ? <p>Not checked: {result.reason}</p> : (
            <>
              <p>Anonymous: HTTP {result.unauthenticated_probe?.status} ({result.unauthenticated_probe?.latency_ms} ms) {result.unauthenticated_probe?.rejected ? '(rejected)' : '(accepted)'}</p>
              <p>With your credentials: HTTP {result.authenticated_probe?.status} ({result.authenticated_probe?.latency_ms} ms), {result.authenticated_probe?.size_bytes} bytes{result.authenticated_probe?.content_type ? `, ${result.authenticated_probe.content_type}` : ''}</p>
              {result.authenticated_probe?.json_top_level_keys && <p>Top-level keys: {Array.isArray(result.authenticated_probe.json_top_level_keys) ? result.authenticated_probe.json_top_level_keys.join(', ') : result.authenticated_probe.json_top_level_keys}</p>}
              <p className="mt-1"><Badge tone={toneFor(result.contract_ok ? 'COMPLETED' : 'INFERRED')}>{result.contract_ok ? 'consistent with code' : 'review observations'}</Badge></p>
              {(result.observations ?? []).map((o) => <p key={o} className="mt-1 text-amber-300">{o}</p>)}
            </>
          )}
        </div>
      )}
      <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
      <EvidenceList items={a.evidence} />
    </Drawer>
  );
}
