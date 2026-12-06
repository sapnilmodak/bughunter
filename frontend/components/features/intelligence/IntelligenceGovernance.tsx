'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { IcRelationship, IcRiskPolicy, intelligenceApi } from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Col, Drawer, Empty, ErrorBox, KV, PagedList, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const errMsg = (e: unknown) => (e as any)?.response?.data?.detail || (e as Error)?.message || 'request failed';
const BTN = 'rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40';
const FIELD = 'rounded border border-veil/15 bg-transparent px-2 py-1';
const ADMIN = 'system:admin';

/* ---------------------------------------------------------------------- risk scoring policies */
export function RiskPolicies({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [view, setView] = useState<IcRiskPolicy | null>(null);
  const [confirm, setConfirm] = useState<number | null>(null);
  const [desc, setDesc] = useState('');
  const [def, setDef] = useState('');
  const q = useQuery({ queryKey: ['ic', 'risk-policies'], queryFn: () => intelligenceApi.riskPolicies() });
  const active = q.data?.items.find((p) => p.active);
  const refresh = () => qc.invalidateQueries({ queryKey: ['ic'] });
  const activate = useMutation({
    mutationFn: (v: number) => intelligenceApi.activateRiskPolicy(v),
    onSuccess: (r) => { setConfirm(null); refresh(); toast(`Policy v${r.policy_version} is active. ${r.note}`, 'success'); },
    onError: (e) => toast(errMsg(e), 'error'),
  });
  const create = useMutation({
    mutationFn: () => { let d: Record<string, any>; try { d = JSON.parse(def); } catch { throw new SyntaxError('Policy must be valid JSON'); } return intelligenceApi.createRiskPolicy(desc.trim(), d); },
    onSuccess: (r) => { toast(`Stored as policy v${r.policy_version} (inactive until you activate it)`, 'success'); setDesc(''); setDef(''); refresh(); },
    onError: (e) => toast(e instanceof SyntaxError ? e.message : errMsg(e), 'error'),
  });
  const admin = has(ADMIN);
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Scoring policy versions</h3>
      <p className="mb-3 text-xs text-text-secondary">A policy decides the factors, weights and level thresholds behind every risk score. Policies are versioned and never edited: create a new version, review it, then activate it. Activation affects all workspaces; existing scores change only after Recalculate all.</p>
      {q.isLoading ? <LoadingSpinner /> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : !q.data?.items.length ? <Empty>No policy exists yet. The default is created on first use.</Empty> : (
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Version</th><th>Description</th><th>Status</th><th>Created</th><th /></tr></thead>
          <tbody>{q.data.items.map((p) => (
            <tr key={p.policy_version} className="border-t border-veil/10 align-top">
              <td>v{p.policy_version}</td><td className="max-w-md text-xs">{p.description}<div className="text-text-secondary">{Object.keys(p.definition.factors).length} factors &middot; by {p.created_by}</div></td>
              <td>{p.active ? <Badge tone="text-emerald-300 border-emerald-400/40">active</Badge> : <span className="text-xs text-text-secondary">inactive</span>}</td><td className="text-xs">{fmt(p.created_at)}</td>
              <td className="whitespace-nowrap text-right">
                <button type="button" className="mr-2 text-xs text-accent underline" onClick={() => setView(p)}>View</button>
                {!p.active && (confirm === p.policy_version
                  ? <span className="text-xs"><button type="button" disabled={activate.isPending} onClick={() => activate.mutate(p.policy_version)} className="mr-1 rounded border border-amber-400/50 px-2 py-0.5 text-amber-300 disabled:opacity-40">Confirm activate</button><button type="button" onClick={() => setConfirm(null)} className="text-text-secondary underline">Cancel</button></span>
                  : <button type="button" disabled={!admin} onClick={() => setConfirm(p.policy_version)} className="rounded border border-veil/20 px-2 py-0.5 text-xs disabled:opacity-40">Activate</button>)}
              </td></tr>))}</tbody></table></div>)}
      <h4 className="mb-1 mt-4 text-sm font-medium">New policy version</h4>
      {!admin && <p className="mb-2 text-xs text-text-secondary">Requires the {ADMIN} permission.</p>}
      <input aria-label="Policy description" placeholder="What changed and why" value={desc} maxLength={500} onChange={(e) => setDesc(e.target.value)} className={`mb-2 w-full ${FIELD}`} />
      <textarea aria-label="Policy definition (JSON)" rows={8} value={def} onChange={(e) => setDef(e.target.value)} placeholder="Policy JSON: factors, levels, min_completeness_for_final, asset" className="w-full rounded border border-veil/15 bg-transparent p-2 font-mono text-xs" />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <button type="button" disabled={!active} className={BTN} onClick={() => active && setDef(JSON.stringify(active.definition, null, 2))}>Start from active policy</button>
        <button type="button" disabled={!admin || !desc.trim() || !def.trim() || create.isPending} onClick={() => create.mutate()} className={BTN}>{create.isPending ? 'Saving...' : 'Save as new version'}</button>
      </div>
      {view && (
        <Drawer title={`Risk policy v${view.policy_version}`} onClose={() => setView(null)}>
          <dl><KV label="Status">{view.active ? 'active' : 'inactive'}</KV><KV label="Created">{fmt(view.created_at)} by {view.created_by}</KV><KV label="Description">{view.description}</KV>
            <KV label="Needs completeness">{Math.round(view.definition.min_completeness_for_final * 100)}% of weight to be final</KV></dl>
          <h4 className="mb-1 mt-3 text-sm font-medium">Factors</h4>
          <ul className="space-y-2 text-xs">{Object.entries(view.definition.factors).map(([k, f]) => (
            <li key={k} className="rounded border border-veil/15 p-2"><div className="flex items-center gap-2"><strong>{k.replace(/_/g, ' ')}</strong><Badge>weight {f.weight}</Badge>{f.scale ? <Badge>scale 0-{f.scale}</Badge> : null}</div><p className="mt-1 text-text-secondary">{f.basis}</p>
              {f.map && <p className="mt-1">{Object.entries(f.map).map(([a, b]) => `${a} ${b}`).join(' / ')}</p>}</li>))}</ul>
          <h4 className="mb-1 mt-3 text-sm font-medium">Levels</h4>
          <p className="text-xs">{view.definition.levels.map((l) => `${l.level} from ${l.min}`).join(' / ')}</p>
          {view.definition.not_modelled?.length ? <><h4 className="mb-1 mt-3 text-sm font-medium">Not modelled</h4><ul className="list-disc pl-5 text-xs text-text-secondary">{view.definition.not_modelled.map((n) => <li key={n}>{n}</li>)}</ul></> : null}
          <button type="button" className={`mt-3 ${BTN}`} onClick={() => { setDef(JSON.stringify(view.definition, null, 2)); setDesc(`Based on v${view.policy_version}: `); setView(null); }}>Use as the base of a new version</button>
        </Drawer>)}
    </GlassCard>
  );
}

/* ---------------------------------------------------------------------- AI audit log */
export function AiAuditLog({ ws }: { ws: string }) {
  const [limit, setLimit] = useState(50);
  const q = useQuery({ queryKey: ['ic', ws, 'ai-audit', limit], queryFn: () => intelligenceApi.aiAudit(ws, limit), retry: false });
  const forbidden = (q.error as any)?.response?.status === 403;
  return (
    <GlassCard>
      <div className="mb-1 flex flex-wrap items-center gap-3"><h3 className="text-sm font-medium">AI assistant audit log</h3>
        <label className="ml-auto text-xs text-text-secondary">Rows<select aria-label="Audit rows" value={limit} onChange={(e) => setLimit(Number(e.target.value))} className={`ml-2 ${FIELD}`}>{[25, 50, 100, 200].map((n) => <option key={n}>{n}</option>)}</select></label></div>
      <p className="mb-3 text-xs text-text-secondary">Every request to the AI assistant is recorded with who asked, for what, which model answered, a hash of the prompt (never the text) and the outcome.</p>
      {q.isLoading ? <LoadingSpinner /> : forbidden ? <Empty>Requires the intelligence:triage permission.</Empty> : q.error ? <ErrorBox error={q.error} onRetry={() => q.refetch()} /> : !q.data?.items.length ? <Empty>The AI assistant has not been used in this workspace.</Empty> : (
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>When</th><th>Actor</th><th>Purpose</th><th>Entity</th><th>Model</th><th>Outcome</th><th>Latency</th></tr></thead>
          <tbody>{q.data.items.map((r) => (
            <tr key={r.audit_id} className="border-t border-veil/10 align-top"><td className="whitespace-nowrap text-xs">{fmt(r.created_at)}</td><td className="text-xs">{r.actor}</td><td className="text-xs">{r.purpose.replace(/_/g, ' ')}</td>
              <td className="max-w-[10rem] truncate text-xs" title={r.entity_id ?? ''}>{r.entity_kind ? `${r.entity_kind} ${(r.entity_id ?? '').slice(0, 8)}` : '-'}</td>
              <td className="text-xs">{r.model ?? r.provider}</td><td><StatusBadge value={r.outcome} />{r.error && <div className="max-w-xs text-xs text-red-300">{r.error}</div>}</td><td className="text-xs">{r.latency_ms != null ? `${r.latency_ms} ms` : '-'}</td></tr>))}</tbody></table></div>)}
    </GlassCard>
  );
}

/* ---------------------------------------------------------------------- relationship registry + browser */
export function RelationshipBrowser({ ws }: { ws: string }) {
  const reg = useQuery({ queryKey: ['ic', 'rel-registry'], queryFn: () => intelligenceApi.relationshipTypes(), staleTime: 5 * 60_000 });
  const [open, setOpen] = useState<string | null>(null);
  const cols: Col<IcRelationship>[] = [
    { header: 'Type', cell: (r) => <Badge>{r.rel_type.replace(/_/g, ' ')}</Badge>, exportValue: (r) => r.rel_type },
    { header: 'Source', cell: (r) => <span className="text-xs">{r.source_kind} <code>{r.source_id.slice(0, 8)}</code></span>, exportValue: (r) => r.source_id },
    { header: 'Target', cell: (r) => <span className="text-xs">{r.target_kind} <code>{r.target_id.slice(0, 8)}</code></span>, exportValue: (r) => r.target_id },
    { header: 'Status', cell: (r) => <StatusBadge value={r.status} />, exportValue: (r) => r.status },
    { header: 'Confidence', cell: (r) => r.confidence.toFixed(2), exportValue: (r) => r.confidence },
    { header: 'Last observed', cell: (r) => <span className="text-xs">{fmt(r.last_observed)}</span>, exportValue: (r) => r.last_observed },
  ];
  const sel = reg.data?.types.find((t) => t.rel_type === open);
  return (
    <GlassCard>
      <h3 className="mb-1 text-sm font-medium">Relationships</h3>
      <p className="mb-3 text-xs text-text-secondary">Every edge in the graph is one of a fixed set of relationship types. Filter by type to audit how assets and findings are connected and how well each link is evidenced. Confidence comes from the status of the link, not from guesswork. Click a row for the meaning of its type.</p>
      {reg.error ? <ErrorBox error={reg.error} onRetry={() => reg.refetch()} /> : null}
      {reg.data && (
        <div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-text-secondary">
          <span>Registry v{String(reg.data.registry_version)}</span><span>Confidence policy v{String(reg.data.confidence_policy_version)}</span>
          {Object.entries(reg.data.confidence_by_status).map(([s, c]) => <Badge key={s}>{s.replace(/_/g, ' ')} {c}</Badge>)}
        </div>)}
      <PagedList<IcRelationship> queryKey={['ic', ws, 'relationships']} exportName="intelligence-relationships" searchable={false} columns={cols} emptyHint="No relationships recorded yet. They appear once data sources have been ingested."
        onSelect={(r) => setOpen(r.rel_type)}
        fetcher={(p) => intelligenceApi.relationships(ws, { limit: p.limit, offset: p.offset, rel_type: p.extra?.rel_type || undefined, status: p.extra?.status || undefined })}
        filters={[
          { key: 'rel_type', label: 'Type', options: (reg.data?.types ?? []).map((t) => ({ value: t.rel_type, label: t.rel_type.replace(/_/g, ' ') })) },
          { key: 'status', label: 'Status', options: (reg.data?.statuses ?? []).map((s) => ({ value: s, label: s.replace(/_/g, ' ') })) },
        ]} />
      {sel && (
        <Drawer title={sel.rel_type.replace(/_/g, ' ')} onClose={() => setOpen(null)}>
          <p className="mb-3 text-sm">{sel.description}</p>
          <dl><KV label="From">{sel.source_kinds.join(', ')}</KV><KV label="To">{sel.target_kinds.join(', ')}</KV></dl>
        </Drawer>)}
    </GlassCard>
  );
}

/* ---------------------------------------------------------------------- correlation membership of one entity */
export function EntityCorrelations({ ws, kind, id }: { ws: string; kind: 'asset' | 'finding'; id: string }) {
  const q = useQuery({ queryKey: ['ic', ws, 'entity-corr', kind, id], queryFn: () => intelligenceApi.entityCorrelations(ws, kind, id), retry: false });
  return (
    <>
      <h3 className="mb-1 mt-4 text-sm font-medium">Correlation groups</h3>
      {q.isLoading ? <LoadingSpinner size="sm" /> : q.error ? <p className="text-xs text-red-300">Could not load correlations: {errMsg(q.error)}</p> : !q.data?.items.length ? <Empty>Not part of any correlation group.</Empty> : (
        <ul className="space-y-1 text-xs">{q.data.items.map((g) => <li key={g.group_id}><Badge>{g.rule_id}</Badge> {g.title} <span className="text-text-secondary">confidence {Number(g.confidence).toFixed(2)}</span> <StatusBadge value={g.status} />{g.conflict ? <Badge tone="text-amber-300 border-amber-400/40">conflict</Badge> : null}</li>)}</ul>)}
    </>
  );
}
