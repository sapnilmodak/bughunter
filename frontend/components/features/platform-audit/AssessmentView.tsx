'use client';

import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AssessmentData, AssessmentFeature, AuditItem, platformAuditApi } from '@/lib/api/platform-audit';
import { Badge, Drawer, Empty, ErrorBox, EvidenceList, KV, SEV, StatusBadge, toneFor } from './shared';

const STATUS_ORDER = ['IMPLEMENTED_AND_VERIFIED', 'IMPLEMENTED_UNVERIFIED', 'PARTIALLY_IMPLEMENTED', 'UI_ONLY', 'MOCK_IMPLEMENTATION', 'BROKEN', 'UNUSED', 'MISSING'];

/**
 * Renders a reviewed capability assessment imported from the repository's review register.
 * `assessmentKey` is attack_graph | purple_team | auth_controls.
 */
export function AssessmentView({ assessmentKey, findingComponents, factualKinds }: {
  assessmentKey: 'attack_graph' | 'purple_team' | 'auth_controls';
  findingComponents: string[];
  factualKinds?: ('attack_graph' | 'purple_team')[];
}) {
  const [status, setStatus] = useState('');
  const [sel, setSel] = useState<AssessmentFeature | null>(null);
  const q = useQuery({ queryKey: ['pa', 'assessment'], queryFn: () => platformAuditApi.inventory('assessment', { limit: 50 }) });
  const findings = useQuery({ queryKey: ['pa', 'assess-findings', findingComponents.join()], queryFn: async () => {
    const rows = await Promise.all(findingComponents.map((c) => platformAuditApi.findings({ kind: 'finding', q: c, limit: 100 })));
    const seen = new Map<string, any>();
    rows.forEach((r) => r.items.forEach((f) => findingComponents.includes(f.component || '') && seen.set(f.finding_id, f)));
    return Array.from(seen.values());
  } });
  const inv = useQuery({ queryKey: ['pa', 'assess-inv', factualKinds?.join()], enabled: !!factualKinds?.length, queryFn: async () => (await Promise.all((factualKinds || []).map((k) => platformAuditApi.inventory(k, { limit: 50 })))).flatMap((p) => p.items) });

  const item: AuditItem | undefined = q.data?.items.find((i) => i.key === assessmentKey);
  const a = item?.data as unknown as AssessmentData | undefined;
  const features = useMemo(() => (a?.features ?? []).filter((f) => !status || f.status === status), [a, status]);
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    (a?.features ?? []).forEach((f) => (c[f.status] = (c[f.status] || 0) + 1));
    return c;
  }, [a]);

  if (q.isLoading) return <LoadingSpinner />;
  if (q.error) return <ErrorBox error={q.error} onRetry={() => q.refetch()} />;
  if (!q.data?.run_id) return <GlassCard><Empty>No completed audit run yet.</Empty></GlassCard>;
  if (!a) return <GlassCard><Empty>This run has no reviewed assessment for this area. The audited repository must ship a review register (siorf/platform_audit/reviews/manual_reviews.json) for one to appear.</Empty></GlassCard>;

  return (
    <div className="space-y-3">
      <GlassCard>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="font-heading text-lg">{a.title}</h2>
          <StatusBadge value={item?.verification_status} />
          {a.stale && <Badge tone={toneFor('STALE')}>needs re-review</Badge>}
        </div>
        <p className="mt-2 text-sm">{a.summary}</p>
        <p className="mt-2 text-xs text-text-secondary">Reviewed {a.reviewed_at}. {a.verification_method}</p>
        {a.stale && <p role="alert" className="mt-2 text-xs text-red-300">Code cited by this assessment changed after it was reviewed. Treat unaffected rows as likely, and re-run the review (`review_register pin`) after confirming.</p>}
        <div className="mt-3 flex flex-wrap gap-2 text-xs">
          {STATUS_ORDER.filter((s) => counts[s]).map((s) => (
            <button key={s} type="button" aria-pressed={status === s} onClick={() => setStatus(status === s ? '' : s)} className={`rounded-full border px-2 py-0.5 ${toneFor(s)} ${status && status !== s ? 'opacity-40' : ''}`}>
              {s.replace(/_/g, ' ')} ({counts[s]})
            </button>
          ))}
        </div>
      </GlassCard>

      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Capabilities ({features.length})</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="text-left text-text-secondary"><th className="py-2 pr-4">Capability</th><th className="pr-4">Status</th><th className="pr-4">Relationship class</th><th>Review</th></tr></thead>
            <tbody>
              {features.map((f) => (
                <tr key={f.name} tabIndex={0} onClick={() => setSel(f)} onKeyDown={(e) => e.key === 'Enter' && setSel(f)} className="cursor-pointer border-t border-veil/10 hover:bg-veil/5 focus:bg-veil/5 focus:outline-none">
                  <td className="py-2 pr-4">{f.name}</td>
                  <td className="pr-4"><StatusBadge value={f.status} /></td>
                  <td className="pr-4">{f.relationship_class ? <StatusBadge value={f.relationship_class} /> : <span className="text-text-secondary">-</span>}</td>
                  <td>{f.stale ? <Badge tone={toneFor('STALE')}>stale</Badge> : f.evidence?.length ? <Badge tone={toneFor('CURRENT')}>current</Badge> : <span className="text-xs text-text-secondary">no cited code (absence)</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </GlassCard>

      {(a.measurements?.length ?? 0) > 0 && (
        <GlassCard>
          <h3 className="mb-2 text-sm font-medium">Measurements</h3>
          <ul className="space-y-2 text-sm">{a.measurements!.map((m, i) => <li key={i}><b>{m.what}:</b> {m.value}<div className="text-xs text-text-secondary">{m.environment}</div></li>)}</ul>
        </GlassCard>
      )}

      {(a.gaps?.length ?? 0) > 0 && (
        <GlassCard>
          <h3 className="mb-2 text-sm font-medium">Gap assessment</h3>
          <ul className="space-y-2 text-sm">
            {a.gaps!.map((g) => (
              <li key={g.id}><Badge tone={SEV[g.priority === 'high' ? 'high' : g.priority === 'medium' ? 'medium' : 'low']}>{g.priority}</Badge> <b>{g.title}</b><div className="text-text-secondary">{g.recommendation}</div></li>
            ))}
          </ul>
        </GlassCard>
      )}

      <GlassCard>
        <h3 className="mb-2 text-sm font-medium">Related security findings</h3>
        {findings.isLoading ? <LoadingSpinner size="sm" /> : (findings.data?.length ? (
          <ul className="space-y-1 text-sm">{findings.data.map((f: any) => <li key={f.finding_id}><Badge tone={SEV[f.severity]}>{f.severity}</Badge> {f.title} <StatusBadge value={f.verification_status} /></li>)}</ul>
        ) : <Empty>None recorded for this area.</Empty>)}
      </GlassCard>

      {factualKinds && (
        <GlassCard>
          <h3 className="mb-2 text-sm font-medium">Source inventory (discovered, not exercised)</h3>
          {inv.isLoading ? <LoadingSpinner size="sm" /> : (inv.data?.length ? (
            <ul className="text-sm">{inv.data.map((i) => <li key={i.item_id}><code className="text-xs">{i.data.source_path}</code> — {i.data.python_files} files, {i.data.lines_of_code} lines, {i.data.api_endpoints} API endpoints, {i.data.test_files} test files</li>)}</ul>
          ) : <Empty>Nothing discovered.</Empty>)}
          <p className="mt-2 text-xs text-text-secondary">These engines were inventoried from source; they were not run against any target during the audit.</p>
        </GlassCard>
      )}

      {sel && (
        <Drawer title={sel.name} onClose={() => setSel(null)}>
          <dl>
            <KV label="Status"><StatusBadge value={sel.status} /></KV>
            {sel.relationship_class && <KV label="Relationship class"><StatusBadge value={sel.relationship_class} /></KV>}
            <KV label="Notes">{sel.notes}</KV>
          </dl>
          <h3 className="mb-1 mt-4 text-sm font-medium">Evidence</h3>
          <EvidenceList items={sel.evidence?.map((e) => ({ path: e.path, line_start: e.line_start, line_end: e.line_end, state: e.state }))} />
          {!sel.evidence?.length && <Empty>This conclusion rests on the absence of code; no file can be cited.</Empty>}
        </Drawer>
      )}
    </div>
  );
}
