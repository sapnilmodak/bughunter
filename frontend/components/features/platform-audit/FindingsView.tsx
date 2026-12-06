'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { AuditFinding, platformAuditApi } from '@/lib/api/platform-audit';
import { useUIStore } from '@/lib/store/uiStore';
import { canManage, Col, Drawer, EvidenceList, KV, Badge, PagedList, SEV, StatusBadge, toneFor, usePermissions } from './shared';

const STATUSES = ['open', 'accepted_risk', 'resolved', 'false_positive'];

/** kind='finding' = Security Audit; kind='technical_debt' = Technical Debt. */
export function FindingsView({ kind, onCrumb }: { kind: 'finding' | 'technical_debt'; onCrumb: (c: string | null) => void }) {
  const [sel, setSel] = useState<AuditFinding | null>(null);
  useEffect(() => { onCrumb(sel ? sel.title : null); }, [sel, onCrumb]);
  const cols: Col<AuditFinding>[] = [
    { header: 'Severity', sort: 'severity_rank', cell: (f) => <Badge tone={SEV[f.severity]}>{f.severity}</Badge>, exportValue: (f) => f.severity },
    { header: 'Title', sort: 'title', cell: (f) => f.title, exportValue: (f) => f.title },
    { header: 'Component', sort: 'component', cell: (f) => <span className="text-xs">{f.component}</span>, exportValue: (f) => f.component },
    { header: 'Verification', cell: (f) => <StatusBadge value={f.verification_status} />, exportValue: (f) => f.verification_status },
    { header: 'Status', cell: (f) => f.status.replace('_', ' '), exportValue: (f) => f.status },
    { header: 'Description', exportOnly: true, cell: () => null, exportValue: (f) => f.description },
    { header: 'Impact', exportOnly: true, cell: () => null, exportValue: (f) => f.impact },
    { header: 'Remediation', exportOnly: true, cell: () => null, exportValue: (f) => f.remediation },
  ];
  return (
    <>
      <PagedList<AuditFinding>
        queryKey={['pa', 'findings', kind]}
        fetcher={(p) => platformAuditApi.findings({ kind, q: p.q, limit: p.limit, offset: p.offset, sort: p.sort, desc: p.desc, severity: p.extra?.severity || undefined, status: p.extra?.status || undefined })}
        columns={cols}
        onSelect={setSel}
        exportName={kind === 'finding' ? 'security-findings' : 'technical-debt'}
        defaultSort="severity_rank"
        filters={[
          { key: 'severity', label: 'Severity', options: ['critical', 'high', 'medium', 'low', 'info'].map((s) => ({ value: s, label: s })) },
          { key: 'status', label: 'Status', options: STATUSES.map((s) => ({ value: s, label: s.replace('_', ' ') })) },
        ]}
      />
      {sel && <FindingDrawer id={sel.finding_id} onClose={() => setSel(null)} />}
    </>
  );
}

function FindingDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const toast = useUIStore((s) => s.addToast);
  const { has } = usePermissions();
  const [note, setNote] = useState('');
  const { data, isLoading } = useQuery({ queryKey: ['pa', 'finding', id], queryFn: () => platformAuditApi.getFinding(id) });
  const upd = useMutation({
    mutationFn: (status: string) => platformAuditApi.updateFinding(id, status, note || undefined),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['pa'] }); toast('Finding updated', 'success'); },
    onError: (e: Error) => toast(e.message || 'Update failed', 'error'),
  });
  const writable = has(canManage);
  return (
    <Drawer title={data?.title || 'Finding'} onClose={onClose}>
      {isLoading || !data ? <LoadingSpinner /> : (
        <>
          <dl>
            <KV label="Severity"><Badge tone={SEV[data.severity]}>{data.severity}</Badge></KV>
            <KV label="Verification"><StatusBadge value={data.verification_status} /></KV>
            <KV label="Status">{data.status.replace('_', ' ')}</KV>
            <KV label="Component">{data.component}</KV>
            <KV label="Source">{data.source_path ? <code className="text-xs">{data.source_path}{data.line ? `:${data.line}` : ''}</code> : null}</KV>
          </dl>
          {data.verification_status === 'INFERRED' && <p className="mb-2 text-xs text-amber-300">Inferred by static analysis; middleware-level controls are invisible to it. Confirm before acting.</p>}
          {data.verification_status === 'STALE_REVIEW' && <p role="alert" className="mb-2 text-xs text-red-300">The code cited by this review has changed since it was confirmed. Re-review before relying on it.</p>}
          <h3 className="mb-1 mt-3 text-sm font-medium">Description</h3><p className="whitespace-pre-line text-sm">{data.description}</p>
          {data.impact && (<><h3 className="mb-1 mt-3 text-sm font-medium">Impact</h3><p className="text-sm">{data.impact}</p></>)}
          {data.remediation && (<><h3 className="mb-1 mt-3 text-sm font-medium">Recommended remediation</h3><p className="text-sm">{data.remediation}</p></>)}
          <h3 className="mb-1 mt-3 text-sm font-medium">Evidence</h3>
          <EvidenceList items={data.evidence} />
          <h3 className="mb-1 mt-4 text-sm font-medium">Triage</h3>
          {!writable && <p className="mb-2 text-xs text-text-secondary">Changing status requires the platform_audit:manage permission.</p>}
          <input aria-label="Status note" placeholder="Optional note (recorded in the audit trail)" value={note} onChange={(e) => setNote(e.target.value)} disabled={!writable} className="mb-2 w-full rounded border border-veil/15 bg-transparent px-3 py-1.5 text-sm disabled:opacity-50" maxLength={2000} />
          <div className="flex flex-wrap gap-2 text-xs">
            {STATUSES.map((s) => (
              <button key={s} type="button" disabled={!writable || data.status === s || upd.isPending} onClick={() => upd.mutate(s)} className={`rounded border px-2 py-1 disabled:opacity-40 ${data.status === s ? toneFor('COMPLETED') : 'border-veil/20'}`}>
                {s.replace('_', ' ')}
              </button>
            ))}
          </div>
        </>
      )}
    </Drawer>
  );
}
