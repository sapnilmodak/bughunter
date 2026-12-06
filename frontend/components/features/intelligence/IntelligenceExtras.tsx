'use client';

import { useMemo, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import {
  IcAsset, IcCorrelation, IcDqIssue, IcGraph, IcMerge, IcRisk, INTELLIGENCE_PERMISSIONS, intelligenceApi,
} from '@/lib/api/intelligence';
import { useUIStore } from '@/lib/store/uiStore';
import { Badge, Col, Drawer, Empty, ErrorBox, KV, PagedList, SEV, StatusBadge, usePermissions } from '@/components/features/platform-audit/shared';

const fmt = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString() : '-');
const P = INTELLIGENCE_PERMISSIONS;
const RISK_TONE: Record<string, string> = { critical: SEV.critical, high: SEV.high, medium: SEV.medium, low: SEV.low, info: SEV.info };
const pct = (n: number) => `${Math.round(n * 100)}%`;

function useToast() { return useUIStore((s) => s.addToast); }
function NeedPerm({ perm }: { perm: string }) { return <p className="mb-2 text-xs text-text-secondary">Requires the {perm} permission.</p>; }

// ---------------------------------------------------------------- AI assistant panel (clearly separated from verified facts)
export function AiPanel({ ws, purpose, entityId }: { ws: string; purpose: 'explain_finding' | 'summarize_asset'; entityId: string }) {
  const { has } = usePermissions();
  const toast = useToast();
  const status = useQuery({ queryKey: ['ic', ws, 'ai-status'], queryFn: () => intelligenceApi.aiStatus(ws) });
  const ask = useMutation({ mutationFn: () => intelligenceApi.aiAsk(ws, purpose, entityId), onError: (e: Error) => toast(e.message || 'AI request failed', 'error') });
  const can = has(P.triage);
  return (
    <section aria-label="AI assistant" className="mt-4 rounded border border-dashed border-amber-400/40 p-3">
      <h3 className="text-sm font-medium">AI assistant <Badge tone="text-amber-300 border-amber-400/40">unverified · generated</Badge></h3>
      <p className="mt-1 text-xs text-text-secondary">Uses only this record&apos;s stored facts (secrets redacted, evidence content never sent). Its text is not evidence, is never saved to any record, and may be wrong.</p>
      {status.data && !status.data.enabled && <p className="mt-2 text-xs text-text-secondary">Disabled for this workspace. An operator can enable it under Settings.</p>}
      {status.data?.enabled && !status.data.ready && <p className="mt-2 text-xs text-amber-300">Model unavailable: {status.data.reason}</p>}
      {!can && <NeedPerm perm={P.triage} />}
      <button type="button" disabled={!can || !status.data?.ready || ask.isPending} onClick={() => ask.mutate()} className="mt-2 rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">{ask.isPending ? 'Asking…' : purpose === 'explain_finding' ? 'Explain this finding' : 'Summarize this asset'}</button>
      {ask.data && (
        <div className="mt-3 rounded bg-veil/5 p-2 text-sm">
          <p className="whitespace-pre-line">{ask.data.answer}</p>
          {ask.data.unverified_citations.length > 0 && <p role="alert" className="mt-2 text-xs text-amber-300">Cites ids that are not in this record&apos;s context: {ask.data.unverified_citations.join(', ')}. Treat the answer with suspicion.</p>}
          <p className="mt-2 text-[11px] text-text-secondary">{ask.data.provider}{ask.data.model ? ` / ${ask.data.model}` : ''} · based on {ask.data.context_ids.length} stored record id(s) · {ask.data.disclaimer}</p>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- Identity explorer
export function IdentityExplorer({ ws }: { ws: string }) {
  const [sel, setSel] = useState<IcAsset | null>(null);
  const ov = useQuery({ queryKey: ['ic', ws, 'identity-ov'], queryFn: () => intelligenceApi.identityOverview(ws) });
  const cols: Col<IcAsset>[] = [
    { header: 'Identity', sort: 'display_name', cell: (a) => a.display_name, exportValue: (a) => a.display_name },
    { header: 'Workspace role', cell: (a) => String(a.attributes?.workspace_role ?? '-'), exportValue: (a) => a.attributes?.workspace_role },
    { header: 'Platform role', cell: (a) => String(a.attributes?.platform_role ?? '-'), exportValue: (a) => a.attributes?.platform_role },
    { header: 'Lifecycle', sort: 'lifecycle_status', cell: (a) => <StatusBadge value={a.lifecycle_status} />, exportValue: (a) => a.lifecycle_status },
    { header: 'Findings', cell: (a) => a.finding_count ?? 0, exportValue: (a) => a.finding_count ?? 0 },
    { header: 'Last observed', sort: 'last_seen', cell: (a) => <span className="text-xs">{fmt(a.last_seen)}</span>, exportValue: (a) => a.last_seen },
  ];
  return (
    <div className="space-y-3">
      {ov.data && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <GlassCard><div className="text-2xl font-heading">{ov.data.total}</div><div className="text-xs text-text-secondary">Identities</div></GlassCard>
          <GlassCard><div className="text-2xl font-heading">{ov.data.inactive}</div><div className="text-xs text-text-secondary">Inactive</div></GlassCard>
          <GlassCard><div className="text-2xl font-heading">{ov.data.identities_with_findings}</div><div className="text-xs text-text-secondary">With findings</div></GlassCard>
          <GlassCard><div className="text-xs">{Object.entries(ov.data.by_workspace_role).map(([k, v]) => `${v} ${k}`).join(', ') || '-'}</div><div className="text-xs text-text-secondary">By workspace role</div></GlassCard>
        </div>
      )}
      {ov.data && <p className="text-xs text-text-secondary">{ov.data.note}</p>}
      <PagedList<IcAsset> queryKey={['ic', ws, 'identities']} defaultSort="display_name" exportName="intelligence-identities" onSelect={setSel} columns={cols}
        emptyHint="No identities ingested. Run the platform-identities adapter in the Ingestion Center."
        fetcher={(p) => intelligenceApi.assets(ws, { q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, asset_type: 'identity', lifecycle: p.extra?.lifecycle || undefined })}
        filters={[{ key: 'lifecycle', label: 'Lifecycle', options: ['active', 'inactive'].map((t) => ({ value: t, label: t })) }]} />
      {sel && (
        <Drawer title={sel.display_name} onClose={() => setSel(null)}>
          <dl>
            <KV label="Canonical key"><code className="text-xs">{sel.canonical_key}</code></KV>
            {Object.entries(sel.attributes ?? {}).map(([k, v]) => <KV key={k} label={k.replace(/_/g, ' ')}>{String(v)}</KV>)}
            <KV label="Last observed">{fmt(sel.last_seen)}</KV>
          </dl>
        </Drawer>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- Correlation center
export function CorrelationCenter({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [sel, setSel] = useState<IcCorrelation | null>(null);
  const rules = useQuery({ queryKey: ['ic', 'corr-rules'], queryFn: () => intelligenceApi.correlationRules() });
  const run = useMutation({
    mutationFn: () => intelligenceApi.runCorrelation(ws),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast(`Correlation finished: ${r.created} new, ${r.updated} updated`, 'success'); },
    onError: (e: Error) => toast(e.message || 'Correlation failed', 'error'),
  });
  const cols: Col<IcCorrelation>[] = [
    { header: 'Group', cell: (g) => g.title, exportValue: (g) => g.title },
    { header: 'Rule', sort: 'rule_id', cell: (g) => <code className="text-xs">{g.rule_id} v{g.rule_version}</code>, exportValue: (g) => g.rule_id },
    { header: 'Confidence', cell: (g) => g.confidence.toFixed(2), exportValue: (g) => g.confidence },
    { header: 'Status', cell: (g) => <StatusBadge value={g.status} />, exportValue: (g) => g.status },
    { header: 'Conflict', cell: (g) => (g.conflict ? <Badge tone="text-amber-300 border-amber-400/40">conflict</Badge> : '-'), exportValue: (g) => !!g.conflict },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="text-xs text-text-secondary">Deterministic, explainable rules. A correlation is a <b>suggestion</b> until a person confirms it; confirming marks derived relationships verified, rejecting marks them rejected. Nothing is merged automatically.</p>
        <ul className="mt-2 grid gap-1 text-xs md:grid-cols-2">{(rules.data?.items ?? []).map((r) => <li key={r.rule_id}><code>{r.rule_id}</code> · confidence {r.confidence} · {r.description}</li>)}</ul>
        <button type="button" disabled={!has(P.triage) || run.isPending} onClick={() => run.mutate()} className="mt-3 rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">{run.isPending ? 'Running…' : 'Run correlation now'}</button>
        {!has(P.triage) && <NeedPerm perm={P.triage} />}
      </GlassCard>
      <PagedList<IcCorrelation> queryKey={['ic', ws, 'corr']} exportName="intelligence-correlations" onSelect={setSel} columns={cols} searchable={false}
        emptyHint="No correlations yet. Ingest data, then run correlation."
        fetcher={(p) => intelligenceApi.correlations(ws, { limit: p.limit, offset: p.offset, status: p.extra?.status || undefined, rule_id: p.extra?.rule_id || undefined })}
        filters={[{ key: 'status', label: 'Status', options: ['suggested', 'confirmed', 'rejected'].map((s) => ({ value: s, label: s })) }, { key: 'rule_id', label: 'Rule', options: (rules.data?.items ?? []).map((r) => ({ value: r.rule_id, label: r.rule_id })) }]} />
      {sel && <CorrelationDrawer ws={ws} id={sel.group_id} onClose={() => setSel(null)} />}
    </div>
  );
}

function CorrelationDrawer({ ws, id, onClose }: { ws: string; id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [comment, setComment] = useState('');
  const g = useQuery({ queryKey: ['ic', ws, 'corr', id], queryFn: () => intelligenceApi.correlation(ws, id) });
  const rev = useMutation({
    mutationFn: (d: 'confirm' | 'reject' | 'reopen') => intelligenceApi.reviewCorrelation(ws, id, d, comment || undefined),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); setComment(''); toast('Review saved', 'success'); },
    onError: (e: Error) => toast(e.message || 'Review failed', 'error'),
  });
  const d = g.data;
  const can = has(P.triage);
  return (
    <Drawer title={d?.title ?? 'Correlation'} onClose={onClose}>
      {g.isLoading || !d ? <LoadingSpinner /> : (
        <>
          <dl><KV label="Status"><StatusBadge value={d.status} /></KV><KV label="Rule"><code>{d.rule_id} v{d.rule_version}</code></KV><KV label="Confidence">{d.confidence.toFixed(2)} (documented rule confidence, not a probability)</KV>
            {d.reviewed_by && <KV label="Reviewed by">{d.reviewed_by}{d.review_comment ? ` — ${d.review_comment}` : ''}</KV>}</dl>
          {!!d.conflict && <div role="alert" className="my-2 rounded border border-amber-400/35 bg-amber-500/10 p-2 text-xs text-amber-300">Members disagree: <code>{JSON.stringify(d.conflict_detail)}</code>. Review each finding before confirming.</div>}
          <h3 className="mb-1 mt-3 text-sm font-medium">Why these were grouped</h3>
          <pre className="max-h-48 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(d.explanation, null, 2)}</pre>
          <h3 className="mb-1 mt-3 text-sm font-medium">Members ({d.members?.length ?? 0})</h3>
          <ul className="space-y-1 text-xs">{(d.members ?? []).map((m, i) => <li key={i}><Badge>{m.entity_kind}</Badge> {m.label ?? m.entity_id} <span className="text-text-secondary">({m.role})</span></li>)}</ul>
          <h3 className="mb-1 mt-3 text-sm font-medium">Review</h3>
          {!can && <NeedPerm perm={P.triage} />}
          <input aria-label="Review comment" placeholder="Comment (required to reject)" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} disabled={!can} className="mb-2 w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
          <div className="flex gap-2 text-xs">{(['confirm', 'reject', 'reopen'] as const).map((a) => <button key={a} type="button" disabled={!can || rev.isPending} onClick={() => rev.mutate(a)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">{a}</button>)}</div>
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- Risk intelligence
export function RiskIntelligence({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [sel, setSel] = useState<IcRisk | null>(null);
  const ov = useQuery({ queryKey: ['ic', ws, 'risk-ov'], queryFn: () => intelligenceApi.riskOverview(ws) });
  const recalc = useMutation({
    mutationFn: () => intelligenceApi.recalcRisk(ws),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast(`Scored ${r.findings_scored} findings (${r.findings_changed} changed)`, 'success'); },
    onError: (e: Error) => toast(e.message || 'Recalculation failed', 'error'),
  });
  const cols: Col<IcRisk>[] = [
    { header: 'Entity', cell: (r) => <span><Badge>{r.entity_kind}</Badge> {r.entity?.label ?? r.entity_id}</span>, exportValue: (r) => r.entity?.label ?? r.entity_id },
    { header: 'Score', sort: 'score', cell: (r) => (r.score == null ? <span className="text-text-secondary">not scored</span> : r.score.toFixed(1)), exportValue: (r) => r.score },
    { header: 'Level', sort: 'level', cell: (r) => <Badge tone={RISK_TONE[r.level]}>{r.level}</Badge>, exportValue: (r) => r.level },
    { header: 'Completeness', cell: (r) => pct(r.completeness), exportValue: (r) => r.completeness },
    { header: 'Calculated', sort: 'calculated_at', cell: (r) => <span className="text-xs">{fmt(r.calculated_at)}</span>, exportValue: (r) => r.calculated_at },
  ];
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="text-xs text-text-secondary">Scores are explainable sums of weighted factors. A factor with no evidence is shown as <b>missing</b> and excluded (it is never counted as zero risk); completeness shows how much of the policy had evidence. CVSS from the source is kept separately and normalised into the score.</p>
        <button type="button" disabled={!has(P.triage) || recalc.isPending} onClick={() => recalc.mutate()} className="mt-2 rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">{recalc.isPending ? 'Recalculating…' : 'Recalculate all'}</button>
        {!has(P.triage) && <NeedPerm perm={P.triage} />}
      </GlassCard>
      {ov.isLoading ? <LoadingSpinner /> : ov.error ? <ErrorBox error={ov.error} onRetry={() => ov.refetch()} /> : ov.data && (
        <div className="grid gap-3 md:grid-cols-2">
          <GlassCard><h3 className="mb-2 text-sm font-medium">Assets by risk level (policy v{ov.data.policy_version})</h3>
            {Object.keys(ov.data.assets_by_level).length === 0 ? <Empty>No assessments yet. Recalculate to score this workspace.</Empty> : <ul className="space-y-1 text-xs">{['critical', 'high', 'medium', 'low', 'info', 'unscored'].filter((l) => ov.data!.assets_by_level[l]).map((l) => <li key={l}><Badge tone={RISK_TONE[l]}>{l}</Badge> {ov.data!.assets_by_level[l]}</li>)}</ul>}</GlassCard>
          <GlassCard><h3 className="mb-2 text-sm font-medium">Daily average of assessments calculated</h3>
            {ov.data.trend.length === 0 ? <Empty>No history yet.</Empty> : <table className="w-full text-xs"><tbody>{ov.data.trend.slice(-8).map((t) => <tr key={t.day}><td>{t.day}</td><td>{t.avg_score}</td><td className="text-text-secondary">{t.assessments} calcs</td></tr>)}</tbody></table>}
            <p className="mt-1 text-[11px] text-text-secondary">{ov.data.trend_note}</p></GlassCard>
        </div>
      )}
      <PagedList<IcRisk> queryKey={['ic', ws, 'risks']} defaultSort="score" exportName="intelligence-risk" onSelect={setSel} columns={cols} searchable={false} emptyHint="No risk assessments yet."
        fetcher={(p) => intelligenceApi.risks(ws, { limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc ?? true, entity_kind: p.extra?.entity_kind || undefined, level: p.extra?.level || undefined })}
        filters={[{ key: 'entity_kind', label: 'Entity', options: [{ value: 'asset', label: 'asset' }, { value: 'finding', label: 'finding' }] }, { key: 'level', label: 'Level', options: ['critical', 'high', 'medium', 'low', 'info', 'unscored', 'resolved'].map((l) => ({ value: l, label: l })) }]} />
      {sel && <RiskDrawer ws={ws} risk={sel} onClose={() => setSel(null)} />}
    </div>
  );
}

function RiskDrawer({ ws, risk, onClose }: { ws: string; risk: IcRisk; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const d = useQuery({ queryKey: ['ic', ws, 'risk', risk.assessment_id], queryFn: () => intelligenceApi.risk(ws, risk.assessment_id) });
  const h = useQuery({ queryKey: ['ic', ws, 'risk-h', risk.entity_kind, risk.entity_id], queryFn: () => intelligenceApi.riskHistory(ws, risk.entity_kind, risk.entity_id) });
  const crit = useMutation({
    mutationFn: (c: string | null) => intelligenceApi.setCriticality(ws, risk.entity_id, c),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast('Criticality saved; risk recalculated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not save criticality', 'error'),
  });
  const a = d.data;
  return (
    <Drawer title={a?.entity?.label ?? 'Risk assessment'} onClose={onClose}>
      {d.isLoading || !a ? <LoadingSpinner /> : (
        <>
          <dl><KV label="Level"><Badge tone={RISK_TONE[a.level]}>{a.level}</Badge></KV><KV label="Score">{a.score ?? 'not scored'}</KV><KV label="Completeness">{pct(a.completeness)}{a.provisional ? ' — provisional' : ''}</KV><KV label="Policy">v{a.policy_version}</KV><KV label="Calculated">{fmt(a.calculated_at)} ({a.trigger})</KV></dl>
          <h3 className="mb-1 mt-3 text-sm font-medium">Explanation</h3>
          <pre className="whitespace-pre-wrap rounded bg-veil/5 p-2 text-xs">{a.explanation}</pre>
          <h3 className="mb-1 mt-3 text-sm font-medium">Factors</h3>
          <table className="w-full text-xs"><thead><tr className="text-left text-text-secondary"><th>Factor</th><th>Input</th><th>Weight</th><th>Points</th></tr></thead>
            <tbody>{(a.factors ?? []).map((f) => <tr key={f.factor} className="border-t border-veil/10" title={f.basis}><td className="py-1">{f.factor.replace(/_/g, ' ')}</td><td>{f.missing ? <Badge tone="text-amber-300 border-amber-400/40">missing</Badge> : f.raw_value}</td><td>{f.weight}</td><td>{f.contribution ?? '-'}</td></tr>)}</tbody></table>
          {risk.entity_kind === 'asset' && (
            <>
              <h3 className="mb-1 mt-3 text-sm font-medium">Business criticality (analyst input)</h3>
              {!has(P.triage) && <NeedPerm perm={P.triage} />}
              <div className="flex flex-wrap gap-2 text-xs">{['critical', 'high', 'medium', 'low'].map((c) => <button key={c} type="button" disabled={!has(P.triage) || crit.isPending} onClick={() => crit.mutate(c)} className={`rounded border px-2 py-1 disabled:opacity-40 ${a.entity?.criticality === c ? 'border-accent/60 text-accent' : 'border-veil/20'}`}>{c}</button>)}
                <button type="button" disabled={!has(P.triage) || crit.isPending} onClick={() => crit.mutate(null)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">clear</button></div>
            </>
          )}
          <h3 className="mb-1 mt-3 text-sm font-medium">History</h3>
          <ul className="space-y-1 text-xs">{(h.data?.items ?? []).map((x) => <li key={x.assessment_id}>{fmt(x.calculated_at)}: {x.score ?? 'not scored'} ({x.level}) · {x.trigger}</li>)}</ul>
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- Merge review
export function MergeReview({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const [sel, setSel] = useState<IcMerge | null>(null);
  const [comment, setComment] = useState('');
  const sug = useMutation({
    mutationFn: () => intelligenceApi.suggestMerges(ws),
    onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['ic', ws, 'merges'] }); toast(`${r.created} new suggestion(s) from ${r.candidates} candidate(s)`, 'success'); },
    onError: (e: Error) => toast(e.message || 'Failed', 'error'),
  });
  const decide = useMutation({
    mutationFn: (d: 'approve' | 'reject' | 'reverse') => intelligenceApi.decideMerge(ws, sel!.merge_id, d, comment),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); setSel(null); setComment(''); toast('Decision recorded', 'success'); },
    onError: (e: Error) => toast(e.message || 'Decision failed', 'error'),
  });
  const cols: Col<IcMerge>[] = [
    { header: 'Primary', cell: (m) => `${m.primary_name} (${m.primary_type})`, exportValue: (m) => m.primary_name },
    { header: 'Secondary', cell: (m) => `${m.secondary_name} (${m.secondary_type})`, exportValue: (m) => m.secondary_name },
    { header: 'Confidence', cell: (m) => m.confidence.toFixed(2), exportValue: (m) => m.confidence },
    { header: 'Status', cell: (m) => <StatusBadge value={m.status} />, exportValue: (m) => m.status },
  ];
  const can = has(P.triage);
  const next = sel?.status === 'suggested' ? (['approve', 'reject'] as const) : sel?.status === 'approved' ? (['reverse'] as const) : ([] as const);
  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="text-xs text-text-secondary">Two assets are only suggested for merging when they carry the same canonical name under different types. Approval is reversible and deletes nothing: the secondary&apos;s findings and evidence are shown under the primary, and reversing restores both.</p>
        <button type="button" disabled={!can || sug.isPending} onClick={() => sug.mutate()} className="mt-2 rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">Find merge candidates</button>
        {!can && <NeedPerm perm={P.triage} />}
      </GlassCard>
      <PagedList<IcMerge> queryKey={['ic', ws, 'merges']} exportName="intelligence-merges" onSelect={setSel} columns={cols} searchable={false} emptyHint="No merge suggestions."
        fetcher={(p) => intelligenceApi.merges(ws, { limit: p.limit, offset: p.offset, status: p.extra?.status || undefined })}
        filters={[{ key: 'status', label: 'Status', options: ['suggested', 'approved', 'rejected', 'reversed'].map((s) => ({ value: s, label: s })) }]} />
      {sel && (
        <Drawer title={`${sel.primary_name} ⇄ ${sel.secondary_name}`} onClose={() => setSel(null)}>
          <dl><KV label="Status"><StatusBadge value={sel.status} /></KV><KV label="Rule"><code>{sel.rule_id}</code></KV><KV label="Confidence">{sel.confidence.toFixed(2)}</KV>{sel.decided_by && <KV label="Decided by">{sel.decided_by}{sel.decision_comment ? ` — ${sel.decision_comment}` : ''}</KV>}</dl>
          <pre className="mt-2 max-h-40 overflow-auto rounded bg-veil/5 p-2 text-[11px]">{JSON.stringify(sel.explanation, null, 2)}</pre>
          {next.length > 0 && (
            <>
              <input aria-label="Decision comment" placeholder="Comment (required)" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={2000} disabled={!can} className="my-2 w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
              <div className="flex gap-2 text-xs">{next.map((a) => <button key={a} type="button" disabled={!can || !comment.trim() || decide.isPending} onClick={() => decide.mutate(a)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">{a}</button>)}</div>
            </>
          )}
        </Drawer>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- Data-quality issue workflow
export function QualityIssues({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const sync = useMutation({
    mutationFn: () => intelligenceApi.syncQuality(ws),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws, 'dq-issues'] }); toast('Checks re-run; issues updated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Failed', 'error'),
  });
  const cols: Col<IcDqIssue>[] = [
    { header: 'Check', sort: undefined, cell: (i) => <code className="text-xs">{i.check_id}</code>, exportValue: (i) => i.check_id },
    { header: 'Severity', cell: (i) => <Badge tone={SEV[i.severity]}>{i.severity}</Badge>, exportValue: (i) => i.severity },
    { header: 'Entity', cell: (i) => <code className="break-all text-xs">{i.entity_id}</code>, exportValue: (i) => i.entity_id },
    { header: 'Status', cell: (i) => <StatusBadge value={i.status} />, exportValue: (i) => i.status },
    { header: 'Detected', cell: (i) => <span className="text-xs">{fmt(i.last_detected)}</span>, exportValue: (i) => i.last_detected },
  ];
  const act = (status: IcDqIssue['status']) => async (rows: IcDqIssue[]) => {
    const note = status === 'resolved' || status === 'wont_fix' ? window.prompt(`Note for marking ${rows.length} issue(s) ${status.replace('_', ' ')} (required)`) : undefined;
    if ((status === 'resolved' || status === 'wont_fix') && !note?.trim()) throw new Error('A note is required');
    for (const r of rows) await intelligenceApi.updateIssue(ws, r.issue_id, status, note || undefined);
    return `${rows.length} issue(s) set to ${status.replace('_', ' ')}`;
  };
  const can = has(P.triage);
  return (
    <div className="space-y-2">
      <GlassCard><div className="flex flex-wrap items-center gap-3"><p className="text-xs text-text-secondary">Persisted issues with a lifecycle. Issues that are no longer detected resolve themselves; a resolved issue that comes back reopens.</p>
        <button type="button" disabled={!has(P.ingest) || sync.isPending} onClick={() => sync.mutate()} className="rounded border border-veil/20 px-3 py-1 text-sm disabled:opacity-40">Re-run checks</button></div></GlassCard>
      <PagedList<IcDqIssue> queryKey={['ic', ws, 'dq-issues']} exportName="intelligence-dq-issues" columns={cols} searchable={false} rowId={(i) => i.issue_id}
        bulkActions={[{ label: 'Acknowledge', run: act('acknowledged'), disabled: !can }, { label: 'Resolve', run: act('resolved'), disabled: !can }, { label: "Won't fix", run: act('wont_fix'), disabled: !can }, { label: 'Reopen', run: act('open'), disabled: !can }]}
        emptyHint="No persisted issues. Re-run checks to record them."
        fetcher={(p) => intelligenceApi.qualityIssues(ws, { limit: p.limit, offset: p.offset, status: p.extra?.status || undefined })}
        filters={[{ key: 'status', label: 'Status', options: ['open', 'acknowledged', 'resolved', 'wont_fix'].map((s) => ({ value: s, label: s.replace('_', ' ') })) }]} />
    </div>
  );
}

// ---------------------------------------------------------------- Operations health
export function OperationsHealth({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const o = useQuery({ queryKey: ['ic', ws, 'ops'], queryFn: () => intelligenceApi.operations(ws), refetchInterval: 15000 });
  const disp = useMutation({ mutationFn: () => intelligenceApi.dispatchEvents(ws), onSuccess: (r) => { qc.invalidateQueries({ queryKey: ['ic', ws, 'ops'] }); toast(`Delivered ${r.processed}, retried ${r.retried}, dead ${r.dead}`, 'success'); }, onError: (e: Error) => toast(e.message, 'error') });
  const reset = useMutation({ mutationFn: (a: string) => intelligenceApi.resetCheckpoint(ws, a), onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws, 'ops'] }); toast('Checkpoint cleared; the next resumable run starts from the beginning', 'success'); }, onError: (e: Error) => toast(e.message, 'error') });
  const ret = useMutation({
    mutationFn: (dry: boolean) => intelligenceApi.retention(ws, dry),
    onSuccess: (r) => toast(`${r.dry_run ? 'Would expire' : 'Expired'} ${r.evidence_affected} evidence item(s) older than ${r.retention_days} days`, 'success'),
    onError: (e: Error) => toast(e.message, 'error'),
  });
  if (o.isLoading) return <LoadingSpinner />;
  if (o.error || !o.data) return <ErrorBox error={o.error} onRetry={() => o.refetch()} />;
  const d = o.data;
  return (
    <div className="space-y-3">
      <GlassCard>
        <h3 className="text-sm font-medium">Health: {d.healthy ? <Badge tone="text-emerald-300 border-emerald-400/40">no problems detected</Badge> : <Badge tone="text-amber-300 border-amber-400/40">attention needed</Badge>}</h3>
        {d.problems.length > 0 && <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-amber-300">{d.problems.map((p) => <li key={p}>{p}</li>)}</ul>}
        <p className="mt-2 text-[11px] text-text-secondary">Database backend: {d.backend}. Counters below are {d.telemetry.scope}.</p>
      </GlassCard>
      <div className="grid gap-3 md:grid-cols-2">
        <GlassCard><h3 className="mb-2 text-sm font-medium">Event pipeline</h3>
          <p className="text-xs">{Object.entries(d.events.by_status).map(([k, v]) => `${v} ${k}`).join(', ') || 'no events'}{d.events.oldest_pending_age_s != null ? ` · oldest pending ${d.events.oldest_pending_age_s}s` : ''}</p>
          <p className="mt-1 text-xs text-text-secondary">Loop: {d.event_loop.running ? `running every ${d.event_loop.interval_s}s, ${d.event_loop.runs ?? 0} pass(es), last ${fmt(d.event_loop.last_run_at)}` : d.event_loop.note ?? 'not running'}{d.event_loop.last_error ? ` · last error: ${d.event_loop.last_error}` : ''}</p>
          <button type="button" disabled={!has(P.ingest) || disp.isPending} onClick={() => disp.mutate()} className="mt-2 rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">Deliver pending events now</button></GlassCard>
        <GlassCard><h3 className="mb-2 text-sm font-medium">Ingestion checkpoints</h3>
          {d.ingestion.checkpoints.length === 0 ? <Empty>No checkpoints yet (set by completed, unbounded runs).</Empty> : <ul className="space-y-1 text-xs">{d.ingestion.checkpoints.map((c) => <li key={c.adapter_id}><code>{c.adapter_id}</code> up to {fmt(c.high_water)} <button type="button" disabled={!has(P.ingest) || reset.isPending} onClick={() => reset.mutate(c.adapter_id)} className="ml-2 text-accent hover:underline disabled:opacity-40">reset</button></li>)}</ul>}
          {d.ingestion.stuck_running > 0 && <p className="mt-1 text-xs text-amber-300">{d.ingestion.stuck_running} batch(es) stuck in &apos;running&apos;.</p>}</GlassCard>
        <GlassCard><h3 className="mb-2 text-sm font-medium">Evidence storage</h3>
          <p className="text-xs">{Object.entries(d.evidence.by_storage).map(([k, v]) => `${v} ${k}`).join(', ') || 'none'} · {d.evidence.expired} expired</p>
          <p className="mt-1 text-xs text-text-secondary">Encryption at rest: {d.evidence.encryption.configured ? (d.evidence.encryption.usable ? `on (${d.evidence.encryption.algorithm})` : 'configured but key unusable') : 'not configured'}. {d.evidence.encryption.note}</p>
          <div className="mt-2 flex gap-2 text-xs"><button type="button" disabled={!has(P.triage) || ret.isPending} onClick={() => ret.mutate(true)} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">Preview retention</button>
            <button type="button" disabled={!has(P.triage) || ret.isPending} onClick={() => { if (window.confirm('Remove the content of expired evidence? Hashes and links are kept.')) ret.mutate(false); }} className="rounded border border-veil/20 px-2 py-1 disabled:opacity-40">Apply retention</button></div></GlassCard>
        <GlassCard><h3 className="mb-2 text-sm font-medium">Telemetry (this process)</h3>
          <ul className="space-y-0.5 text-xs">{Object.entries(d.telemetry.counters).map(([k, v]) => <li key={k}><code>{k}</code> {v}</li>)}{Object.entries(d.telemetry.timings).map(([k, t]) => <li key={k}><code>{k}</code> avg {t.avg_ms} ms · max {t.max_ms} ms · n={t.count}</li>)}</ul>
          {Object.keys(d.telemetry.counters).length === 0 && <Empty>Nothing recorded since this process started.</Empty>}</GlassCard>
      </div>
      <GlassCard><h3 className="mb-2 text-sm font-medium">Recent ingestion batches</h3>
        <ul className="space-y-1 text-xs">{d.ingestion.recent.map((b) => <li key={b.batch_id}><code>{b.adapter_id}</code> <StatusBadge value={b.status} /> {fmt(b.started_at)}</li>)}{d.ingestion.recent.length === 0 && <Empty>No batches.</Empty>}</ul></GlassCard>
    </div>
  );
}

// ---------------------------------------------------------------- Settings (workspace policy, source ownership)
export function IntelligenceSettings({ ws }: { ws: string }) {
  const qc = useQueryClient();
  const toast = useToast();
  const { has } = usePermissions();
  const s = useQuery({ queryKey: ['ic', ws, 'settings'], queryFn: () => intelligenceApi.settings(ws) });
  const src = useQuery({ queryKey: ['ic', ws, 'sources'], queryFn: () => intelligenceApi.sources(ws) });
  const set = useMutation({
    mutationFn: (v: { key: string; value: number | boolean }) => intelligenceApi.setSetting(ws, v.key, v.value),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws] }); toast('Setting saved', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not save', 'error'),
  });
  const own = useMutation({
    mutationFn: (v: { table: string; assign: boolean }) => (v.assign ? intelligenceApi.assignSource(ws, v.table) : intelligenceApi.releaseSource(ws, v.table)),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['ic', ws, 'sources'] }); toast('Source ownership updated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Could not update ownership', 'error'),
  });
  const can = has(P.ingest);
  const [days, setDays] = useState<Record<string, string>>({});
  if (s.isLoading || src.isLoading) return <LoadingSpinner />;
  if (s.error || !s.data) return <ErrorBox error={s.error} onRetry={() => s.refetch()} />;
  const num = (key: 'evidence_retention_days' | 'stale_asset_days', label: string, hint: string) => (
    <label className="block text-sm">{label}
      <span className="ml-2 inline-flex gap-2"><input type="number" min={1} value={days[key] ?? String(s.data![key])} onChange={(e) => setDays({ ...days, [key]: e.target.value })} disabled={!can} className="w-24 rounded border border-veil/15 bg-transparent px-2 py-1" />
        <button type="button" disabled={!can || set.isPending} onClick={() => set.mutate({ key, value: Number(days[key] ?? s.data![key]) })} className="rounded border border-veil/20 px-2 py-1 text-xs disabled:opacity-40">Save</button></span>
      <span className="block text-xs text-text-secondary">{hint}</span></label>
  );
  return (
    <div className="space-y-3">
      {!can && <NeedPerm perm={P.ingest} />}
      <GlassCard className="space-y-3">
        <h3 className="text-sm font-medium">Workspace policy</h3>
        {num('evidence_retention_days', 'Evidence retention (days)', 'Content of evidence older than this and linked only to closed / false-positive / remediated findings can be expired (hash and links are kept).')}
        {num('stale_asset_days', 'Stale asset threshold (days)', 'Active assets not observed for this long are reported by the data-quality check (absence does not imply deletion).')}
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={s.data.ai_enabled} disabled={!can || set.isPending} onChange={(e) => set.mutate({ key: 'ai_enabled', value: e.target.checked })} />AI assistance enabled
          <span className="text-xs text-text-secondary">Off by default. When on, redacted stored facts of a record may be sent to the configured local model only.</span></label>
      </GlassCard>
      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Source ownership</h3>
        <p className="mb-2 text-xs text-text-secondary">Most engine result tables carry no workspace. Each such table belongs to exactly one workspace; a second workspace cannot ingest it until the owner releases it (or an administrator reassigns it).</p>
        <table className="w-full text-sm"><thead><tr className="text-left text-text-secondary"><th>Table</th><th>Adapter</th><th>Ownership</th><th /></tr></thead>
          <tbody>{(src.data?.items ?? []).map((i) => (
            <tr key={i.adapter_id} className="border-t border-veil/10"><td className="py-1"><code>{i.source_table}</code></td><td>{i.adapter_id}</td>
              <td>{i.scoped ? 'workspace-attributed by the engine' : i.owned_by_this_workspace ? 'this workspace' : i.owner ? 'another workspace' : 'unassigned'}</td>
              <td>{!i.scoped && (i.owned_by_this_workspace ? <button type="button" disabled={!can || own.isPending} onClick={() => own.mutate({ table: i.source_table, assign: false })} className="text-xs text-accent hover:underline disabled:opacity-40">Release</button>
                : !i.owner && <button type="button" disabled={!can || own.isPending} onClick={() => own.mutate({ table: i.source_table, assign: true })} className="text-xs text-accent hover:underline disabled:opacity-40">Assign to this workspace</button>)}</td></tr>))}</tbody></table>
      </GlassCard>
    </div>
  );
}

// ---------------------------------------------------------------- Graph canvas (drawn graph: zoom/pan, filters, path, export)
type GNode = IcGraph['nodes'][number];
type GEdge = IcGraph['edges'][number];
const W = 900, H = 520;

function layout(nodes: GNode[], edges: GEdge[], root: string) {
  const adj = new Map<string, string[]>();
  nodes.forEach((n) => adj.set(n.id, []));
  edges.forEach((e) => { adj.get(e.source_id)?.push(e.target_id); adj.get(e.target_id)?.push(e.source_id); });
  const depth = new Map<string, number>([[root, 0]]);
  const q = [root];
  while (q.length) { const c = q.shift()!; for (const n of adj.get(c) ?? []) if (!depth.has(n)) { depth.set(n, depth.get(c)! + 1); q.push(n); } }
  nodes.forEach((n) => { if (!depth.has(n.id)) depth.set(n.id, 1 + Math.max(0, ...depth.values())); });
  const rings = new Map<number, GNode[]>();
  nodes.forEach((n) => { const d = depth.get(n.id)!; rings.set(d, [...(rings.get(d) ?? []), n]); });
  const pos = new Map<string, { x: number; y: number }>();
  rings.forEach((list, d) => list.forEach((n, i) => {
    if (d === 0) { pos.set(n.id, { x: W / 2, y: H / 2 }); return; }
    const a = (2 * Math.PI * i) / list.length + d;
    pos.set(n.id, { x: W / 2 + Math.cos(a) * d * 150, y: H / 2 + Math.sin(a) * d * 105 });
  }));
  return pos;
}

const EDGE_COLOR: Record<string, string> = { verified: '#34d399', observed: '#22d3ee', inferred: '#fbbf24', simulated: '#a78bfa', unverified: '#94a3b8', rejected: '#f87171' };

export function GraphCanvas({ ws, root, rootKind, setRoot }: { ws: string; root: string | null; rootKind: 'asset' | 'finding'; setRoot: (id: string | null, kind?: 'asset' | 'finding') => void }) {
  const toast = useToast();
  const [depth, setDepth] = useState(1);
  const [minConf, setMinConf] = useState(0);
  const [relType, setRelType] = useState('');
  const [search, setSearch] = useState('');
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const [selEdge, setSelEdge] = useState<GEdge | null>(null);
  const [pathTo, setPathTo] = useState('');
  const drag = useRef<{ x: number; y: number } | null>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const hits = useQuery({ queryKey: ['ic', ws, 'gsearch', search], queryFn: () => intelligenceApi.graphSearch(ws, search), enabled: search.trim().length >= 2 });
  const g = useQuery({ queryKey: ['ic', ws, 'gcanvas', root, rootKind, depth, minConf, relType], queryFn: () => intelligenceApi.neighbors(ws, root as string, { depth, min_confidence: minConf, kind: rootKind, rel_type: relType || undefined }), enabled: !!root });
  const hist = useQuery({ queryKey: ['ic', ws, 'relhist', selEdge?.rel_id], queryFn: () => intelligenceApi.relationshipHistory(ws, selEdge!.rel_id), enabled: !!selEdge });
  const path = useQuery({ queryKey: ['ic', ws, 'gpath', root, pathTo], queryFn: () => intelligenceApi.graphPath(ws, root as string, pathTo, 4), enabled: !!root && !!pathTo });
  const pos = useMemo(() => (g.data && root ? layout(g.data.nodes, g.data.edges, root) : new Map()), [g.data, root]);
  const onPath = useMemo(() => new Set((path.data?.edges ?? []).map((e) => e.rel_id)), [path.data]);
  const registry = useQuery({ queryKey: ['ic', 'rel-registry'], queryFn: () => intelligenceApi.relationshipTypes(), staleTime: 5 * 60_000, retry: false });
  const types = useMemo(() => Array.from(new Set([...(registry.data?.types ?? []).map((t) => t.rel_type), ...(g.data?.edges ?? []).map((e) => e.rel_type)])).sort(), [g.data, registry.data]);

  const exportSvg = () => {
    if (!svgRef.current) return;
    const blob = new Blob([new XMLSerializer().serializeToString(svgRef.current)], { type: 'image/svg+xml' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'intelligence-graph.svg'; a.click(); URL.revokeObjectURL(a.href);
  };
  const exportJson = () => {
    if (!g.data) return;
    const blob = new Blob([JSON.stringify({ nodes: g.data.nodes, edges: g.data.edges }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'intelligence-graph.json'; a.click(); URL.revokeObjectURL(a.href);
    toast('Graph exported', 'success');
  };

  return (
    <div className="space-y-3">
      <GlassCard>
        <p className="mb-2 text-xs text-text-secondary">Drag to pan, scroll to zoom, click a node to re-root, click a line for its provenance. Colour = how the relationship was established (inferred is never drawn as verified). The accessible list view below shows the same nodes and edges.</p>
        <div className="flex flex-wrap items-end gap-3 text-xs">
          <input aria-label="Find an entity" placeholder="Search assets by name / key…" value={search} onChange={(e) => setSearch(e.target.value)} className="w-56 rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm" />
          <label className="text-text-secondary">Depth<select value={depth} onChange={(e) => setDepth(Number(e.target.value))} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1"><option value={1}>1</option><option value={2}>2</option></select></label>
          <label className="text-text-secondary">Min confidence<select value={minConf} onChange={(e) => setMinConf(Number(e.target.value))} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1"><option value={0}>any</option><option value={0.5}>0.5</option><option value={0.8}>0.8</option><option value={1}>1.0</option></select></label>
          <label className="text-text-secondary">Type<select value={relType} onChange={(e) => setRelType(e.target.value)} className="ml-2 rounded border border-veil/15 bg-transparent px-2 py-1"><option value="">all</option>{types.map((t) => <option key={t} value={t}>{t}</option>)}</select></label>
          <button type="button" onClick={() => setView({ k: 1, x: 0, y: 0 })} className="text-accent hover:underline">Reset view</button>
          <button type="button" onClick={exportSvg} disabled={!g.data} className="text-accent hover:underline disabled:opacity-40">Export SVG</button>
          <button type="button" onClick={exportJson} disabled={!g.data} className="text-accent hover:underline disabled:opacity-40">Export JSON</button>
        </div>
        {search.trim().length >= 2 && (hits.isLoading ? <p className="mt-2"><LoadingSpinner size="sm" /></p> : <ul className="mt-2 text-sm">{(hits.data?.items ?? []).map((h) => <li key={h.id}><button type="button" className="text-accent underline" onClick={() => { setRoot(h.id, h.kind); setSearch(''); setSelEdge(null); setPathTo(''); }}>{h.label}</button> <span className="text-xs text-text-secondary">{h.type.replace(/_/g, ' ')}</span></li>)}{hits.data?.items.length === 0 && <li className="text-xs text-text-secondary">No matches.</li>}</ul>)}
      </GlassCard>
      {!root ? <GlassCard><Empty>Search for an asset above, or open one from the Asset Explorer, to draw its neighbourhood.</Empty></GlassCard>
        : g.isLoading ? <LoadingSpinner /> : g.error ? <ErrorBox error={g.error} onRetry={() => g.refetch()} /> : g.data && (
          <>
            {g.data.truncated && <div role="alert" className="rounded border border-amber-400/35 bg-amber-500/10 p-2 text-xs text-amber-300">Truncated at server limits ({g.data.limits.max_nodes} nodes / {g.data.limits.max_edges} edges). Raise the confidence or lower the depth.</div>}
            <GlassCard>
              <svg ref={svgRef} role="img" aria-label={`Relationship graph with ${g.data.nodes.length} nodes and ${g.data.edges.length} edges`} viewBox={`0 0 ${W} ${H}`} className="h-[520px] w-full cursor-grab touch-none rounded bg-veil/5"
                onWheel={(e) => setView((v) => ({ ...v, k: Math.min(3, Math.max(0.3, v.k * (e.deltaY < 0 ? 1.1 : 0.9))) }))}
                onPointerDown={(e) => { drag.current = { x: e.clientX, y: e.clientY }; (e.target as Element).setPointerCapture?.(e.pointerId); }}
                onPointerMove={(e) => { if (!drag.current) return; const dx = e.clientX - drag.current.x, dy = e.clientY - drag.current.y; drag.current = { x: e.clientX, y: e.clientY }; setView((v) => ({ ...v, x: v.x + dx, y: v.y + dy })); }}
                onPointerUp={() => { drag.current = null; }}>
                <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
                  {g.data.edges.map((e) => {
                    const a = pos.get(e.source_id), b = pos.get(e.target_id);
                    if (!a || !b) return null;
                    return (
                      <g key={e.rel_id} onClick={(ev) => { ev.stopPropagation(); setSelEdge(e); }} className="cursor-pointer">
                        <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke={EDGE_COLOR[e.status] ?? '#94a3b8'} strokeWidth={onPath.has(e.rel_id) ? 4 : 1.5 + e.confidence} strokeDasharray={e.status === 'inferred' ? '5 4' : undefined} opacity={0.9} />
                        <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="transparent" strokeWidth={12} />
                        <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 3} fontSize={9} textAnchor="middle" fill="currentColor" opacity={0.7}>{e.rel_type}</text>
                      </g>
                    );
                  })}
                  {g.data.nodes.map((n) => {
                    const p = pos.get(n.id);
                    if (!p) return null;
                    const isRoot = n.id === root;
                    return (
                      <g key={n.id} transform={`translate(${p.x} ${p.y})`} onClick={(ev) => { ev.stopPropagation(); if (n.kind === 'asset') { setRoot(n.id); setSelEdge(null); } }} className={n.kind === 'asset' ? 'cursor-pointer' : ''} tabIndex={n.kind === 'asset' ? 0 : undefined}
                        onKeyDown={(ev) => { if (ev.key === 'Enter' && n.kind === 'asset') setRoot(n.id); }} aria-label={`${n.kind} ${n.label}`}>
                        {n.kind === 'finding' ? <rect x={-9} y={-9} width={18} height={18} transform="rotate(45)" fill={n.severity === 'critical' || n.severity === 'high' ? '#f87171' : '#fbbf24'} /> : <circle r={isRoot ? 13 : 9} fill={isRoot ? '#22d3ee' : '#334155'} stroke="#22d3ee" strokeWidth={isRoot ? 3 : 1} />}
                        <text y={isRoot ? 27 : 22} fontSize={10} textAnchor="middle" fill="currentColor">{n.label.length > 28 ? `${n.label.slice(0, 27)}…` : n.label}</text>
                      </g>
                    );
                  })}
                </g>
              </svg>
              <p className="mt-1 text-[11px] text-text-secondary">Circles: assets (large = root). Diamonds: findings. Dashed: inferred. Thick amber: relationships on the inspected path.</p>
            </GlassCard>
            <div className="grid gap-3 md:grid-cols-2">
              <GlassCard>
                <h3 className="mb-2 text-sm font-medium">Path inspection</h3>
                <label className="text-xs text-text-secondary">Find a path from the root to
                  <select value={pathTo} onChange={(e) => setPathTo(e.target.value)} className="ml-2 max-w-[14rem] rounded border border-veil/15 bg-transparent px-2 py-1 text-sm"><option value="">select a node</option>{g.data.nodes.filter((n) => n.id !== root).map((n) => <option key={n.id} value={n.id}>{n.label}</option>)}</select></label>
                {path.isLoading && pathTo && <LoadingSpinner size="sm" />}
                {path.data && (path.data.found ? <ol className="mt-2 list-decimal space-y-1 pl-5 text-xs">{path.data.edges.map((e, i) => <li key={e.rel_id}>{path.data!.nodes[i].label} —<code> {e.rel_type} </code>({e.status}, {e.confidence.toFixed(2)})→ {path.data!.nodes[i + 1].label}</li>)}<li className="list-none text-text-secondary">Weakest link: {path.data.weakest_confidence?.toFixed(2)}</li></ol> : <p className="mt-2 text-xs text-text-secondary">{path.data.note}</p>)}
              </GlassCard>
              <GlassCard>
                <h3 className="mb-2 text-sm font-medium">Relationship provenance</h3>
                {!selEdge ? <Empty>Click a line in the graph.</Empty> : hist.isLoading ? <LoadingSpinner size="sm" /> : hist.data && (
                  <div className="text-xs"><p><code>{selEdge.rel_type}</code> <StatusBadge value={selEdge.status} /> confidence {selEdge.confidence.toFixed(2)}</p><p className="mt-1 text-text-secondary">{hist.data.observation_count} observation(s)</p>
                    <ul className="mt-1 space-y-1">{hist.data.observations.map((o) => <li key={o.obs_id}>{fmt(o.observed_at)} · <code>{o.source_engine}/{o.source_table}#{o.source_row_id}</code></li>)}</ul>
                    {hist.data.observation_count === 0 && <p className="mt-1 text-text-secondary">No direct observations: this edge was derived by a correlation rule and needs human confirmation.</p>}</div>)}
              </GlassCard>
            </div>
            <GlassCard>
              <h3 className="mb-2 text-sm font-medium">Accessible list view ({g.data.nodes.length} nodes · {g.data.edges.length} edges)</h3>
              <ul className="grid gap-1 text-sm md:grid-cols-2">{g.data.nodes.map((n) => <li key={n.id}>{n.kind === 'asset' ? <button type="button" className="text-left text-accent underline" onClick={() => setRoot(n.id)}>{n.label}</button> : n.label} <span className="text-xs text-text-secondary">{n.type.replace(/_/g, ' ')}</span></li>)}</ul>
            </GlassCard>
          </>
        )}
    </div>
  );
}
