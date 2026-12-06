'use client';

/** ATT&CK technique mappings: list, create, inspect and second-person review. A mapping is never coverage. */
import { useState } from 'react';
import { GlassCard } from '@/components/ui/GlassCard';
import { Panel } from '@/components/console';
import { useAuthStore } from '@/lib/store/authStore';
import { Row, purpleOps } from '@/lib/api/purple-ops';
import { Empty, Form, H, Loaded, Split, Status, Table, fmt, inputCls, useGet, usePurple } from './kit';

const SUBJECTS = ['finding', 'vulnerability', 'asset', 'identity', 'graph_element', 'validation_module', 'detection_rule', 'security_control', 'telemetry_source', 'scenario', 'observation'];
const STATES = ['suggested', 'verified', 'rejected', 'stale'];
const CONFIDENCE = ['low', 'medium', 'high'];
const DOMAINS = ['enterprise-attack', 'mobile-attack', 'ics-attack'];

/** One evidence item from the form, or undefined when every part is empty (so a review keeps the evidence already recorded). */
const evidenceOf = (v: Row): Row[] | undefined => {
  const item = Object.fromEntries(['artifact_id', 'reference', 'note'].map((k) => [k, v[`evidence_${k}`]]).filter(([, x]) => x));
  return Object.keys(item).length ? [item] : undefined;
};

const EVIDENCE_FIELDS = [
  { name: 'evidence_artifact_id', label: 'Evidence artifact id' },
  { name: 'evidence_reference', label: 'Evidence reference (ticket, URL, document)' },
  { name: 'evidence_note', label: 'Evidence note' },
];

export function Mappings({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const [f, setF] = useState({ status: '', subject_kind: '', subject_id: '', technique_id: '' });
  const [offset, setOffset] = useState(0);
  const list = useGet(ws, 'mappings', { ...f, limit: 50, offset });
  const { canWrite } = usePurple();
  const set = (k: keyof typeof f, v: string) => { setOffset(0); setF({ ...f, [k]: v }); };
  return (
    <Split
      list={
        <>
          <Panel title="Technique mappings">
            <div className="mb-2 flex flex-wrap gap-2">
              <select aria-label="Mapping status filter" className={inputCls} value={f.status} onChange={(e) => set('status', e.target.value)}><option value="">All states</option>{STATES.map((x) => <option key={x}>{x}</option>)}</select>
              <select aria-label="Subject kind filter" className={inputCls} value={f.subject_kind} onChange={(e) => set('subject_kind', e.target.value)}><option value="">All subjects</option>{SUBJECTS.map((x) => <option key={x}>{x}</option>)}</select>
              <input aria-label="Subject id filter" placeholder="Subject id" className={inputCls} value={f.subject_id} onChange={(e) => set('subject_id', e.target.value)} />
              <input aria-label="Technique filter" placeholder="Technique id" className={inputCls} value={f.technique_id} onChange={(e) => set('technique_id', e.target.value)} />
            </div>
            <Loaded q={list}>
              {(d) => (
                <>
                  <Table rowKey="mapping_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.mapping_id)} empty="No mapping matches." cols={[['Technique', (r) => r.technique_id], ['Subject', (r) => <>{r.subject_kind.replace(/_/g, ' ')} <code className="break-all text-xs">{r.subject_id}</code></>], ['State', (r) => <Status v={r.status} />], ['Confidence', (r) => r.confidence], ['Source', (r) => r.source.replace(/_/g, ' ')]]} />
                  <div className="mt-2 flex items-center gap-2 text-xs"><button type="button" className="text-accent disabled:opacity-40" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</button><span>{d.total ? `${offset + 1}-${offset + d.items.length} of ${d.total}` : '0'}</span><button type="button" className="text-accent disabled:opacity-40" disabled={offset + 50 >= d.total} onClick={() => setOffset(offset + 50)}>Next</button></div>
                </>
              )}
            </Loaded>
          </Panel>
          <Panel title="New mapping (starts as suggested)">
            <p className="text-xs text-text-secondary">Finding and asset ids are checked against this workspace; other subject kinds are stored as unchecked references.</p>
            <Form submit="Create mapping" disabled={!canWrite} why="Requires purple:write." onDone={(r) => setSel(r.mapping_id)}
              run={(v) => purpleOps.post(ws, 'mappings', { subject_kind: v.subject_kind, subject_id: v.subject_id, technique_id: String(v.technique_id).toUpperCase(), domain: v.domain, source: v.source, confidence: v.confidence, methodology: v.methodology, evidence: evidenceOf(v) })}
              fields={[{ name: 'subject_kind', label: 'Subject kind', type: 'select', required: true, options: SUBJECTS }, { name: 'subject_id', label: 'Subject id', required: true }, { name: 'technique_id', label: 'Technique id (T1234 or T1234.001)', required: true }, { name: 'domain', label: 'ATT&CK domain', type: 'select', required: true, options: DOMAINS, initial: 'enterprise-attack' }, { name: 'source', label: 'Source', type: 'select', required: true, options: ['manual', 'ai_suggestion', 'imported', 'rule_metadata'], initial: 'manual' }, { name: 'confidence', label: 'Confidence', type: 'select', required: true, options: CONFIDENCE, initial: 'low' }, { name: 'methodology', label: 'Methodology', type: 'textarea', rows: 2 }, ...EVIDENCE_FIELDS]} />
          </Panel>
        </>
      }
      detail={sel ? <MappingDetail key={sel} ws={ws} id={sel} /> : <GlassCard><Empty>Select a mapping.</Empty></GlassCard>}
    />
  );
}

function MappingDetail({ ws, id }: { ws: string; id: string }) {
  const q = useGet(ws, `mappings/${id}`);
  const me = useAuthStore((s) => s.user?.user_id);
  const { canWrite } = usePurple();
  return (
    <Loaded q={q}>
      {(m) => {
        const own = !!me && me === m.created_by;
        const why = own ? 'A mapping must be reviewed by someone other than its author.' : 'Requires purple:write.';
        return (
          <>
            <Panel title={`${m.technique_id} mapping`}>
              <p className="flex flex-wrap gap-2 text-sm"><Status v={m.status} /> confidence {m.confidence}</p>
              <p className="break-all text-sm">{m.subject_kind.replace(/_/g, ' ')} {m.subject_id}{m.subject_verified_to_exist ? '' : ' (existence not checked by the platform)'}</p>
              <p className="text-xs text-text-secondary">{m.domain} {m.dataset_version} · source {m.source.replace(/_/g, ' ')} · by {m.created_by} on {fmt(m.created_at)}</p>
              <p className="text-xs text-text-secondary">{m.reviewed_by ? `Reviewed by ${m.reviewed_by} on ${fmt(m.reviewed_at)}` : 'Not reviewed'}{m.status_reason ? ` · ${m.status_reason}` : ''}{m.last_verified_at ? ` · last verified ${fmt(m.last_verified_at)}` : ''}</p>
              <H>Methodology</H><p className="text-sm">{m.methodology ?? 'none recorded'}</p>
              <H>Evidence</H><Table rowKey="n" rows={(m.evidence ?? []).map((e: Row, n: number) => ({ ...e, n }))} empty="No evidence recorded." cols={[['Artifact', (e) => e.artifact_id ?? '-'], ['Reference', (e) => e.reference ?? '-'], ['Note', (e) => e.note ?? '-']]} />
              <p className="mt-2 text-xs text-text-secondary">{m.note}.</p>
            </Panel>
            <Panel title="Review">
              <p className="text-xs text-text-secondary">Verification needs evidence and a methodology (already recorded, or entered here). New evidence replaces the recorded list.</p>
              <Form key={`v${m.row_version}`} submit="Verify mapping" disabled={!canWrite || own} why={why}
                run={(v) => purpleOps.post(ws, `mappings/${id}/review`, { decision: 'verify', reason: v.reason, methodology: v.methodology, confidence: v.confidence, evidence: evidenceOf(v) })}
                fields={[{ name: 'methodology', label: 'Methodology', type: 'textarea', rows: 2, initial: m.methodology ?? '' }, { name: 'confidence', label: 'Confidence', type: 'select', required: true, options: CONFIDENCE, initial: m.confidence }, { name: 'reason', label: 'Review note' }, ...EVIDENCE_FIELDS]} />
              <H>Reject</H>
              <Form key={`r${m.row_version}`} submit="Reject mapping" disabled={!canWrite || own} why={why} run={(v) => purpleOps.post(ws, `mappings/${id}/review`, { decision: 'reject', reason: v.reason })} fields={[{ name: 'reason', label: 'Reason for rejection', required: true }]} />
            </Panel>
          </>
        );
      }}
    </Loaded>
  );
}
