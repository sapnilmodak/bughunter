'use client';

import { useEffect, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Layers, ListOrdered, PlusCircle, Search, ShieldCheck, Wrench, XCircle } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinApi,
  digitalTwinRemediationApi,
  DtRemediationImpact,
  DtRemediationRanking,
  DtTwin,
} from '@/lib/api/digital-twin';
import {
  Card,
  Callout,
  CodeBlock,
  EmptyBlock,
  ErrorBlock,
  PanelSkeleton,
  RelTime,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

/** Exact op field shapes from siorf/reasoning/graph.py::apply_changes (ASSET_OPS) and
 *  siorf/identity/analysis.py::apply_changes (IDENTITY_OPS) - the full set evaluate() accepts; it
 *  does not restrict to a scenario-specific subset the way the Simulation Studio does. */
const OP_FIELDS: Record<string, { name: string; label: string; placeholder?: string; list?: boolean }[]> = {
  remove_relationship: [
    { name: 'rel_type', label: 'Relationship type' },
    { name: 'src', label: 'Source asset ID' },
    { name: 'dst', label: 'Destination asset ID' },
  ],
  patch_finding: [{ name: 'finding_id', label: 'Finding ID' }],
  remove_asset: [{ name: 'asset_id', label: 'Asset ID' }],
  remove_membership: [
    { name: 'member', label: 'Member (principal key)' },
    { name: 'group', label: 'Group key' },
  ],
  detach_policy: [
    { name: 'principal', label: 'Principal key' },
    { name: 'policy', label: 'Policy name/ID' },
  ],
  remove_trust: [
    { name: 'role', label: 'Role key' },
    { name: 'principal', label: 'Trusted principal key' },
  ],
  disable_principal: [{ name: 'principal', label: 'Principal key' }],
  remove_edge: [
    { name: 'type', label: 'Edge type' },
    { name: 'src', label: 'Source key' },
    { name: 'dst', label: 'Destination key' },
  ],
  scope_policy: [
    { name: 'policy', label: 'Policy name/ID' },
    { name: 'remove_actions', label: 'Actions to remove (comma-separated)', list: true },
  ],
};
const OPS = Object.keys(OP_FIELDS);

interface ChangeRow {
  id: string;
  op: string;
  fields: Record<string, string>;
}

function rowToChange(row: ChangeRow): Record<string, any> {
  const spec = OP_FIELDS[row.op] || [];
  const out: Record<string, any> = { op: row.op };
  for (const f of spec) {
    const raw = row.fields[f.name] || '';
    out[f.name] = f.list ? raw.split(',').map((x) => x.trim()).filter(Boolean) : raw.trim();
  }
  return out;
}
function rowIncomplete(row: ChangeRow): boolean {
  const spec = OP_FIELDS[row.op] || [];
  return spec.some((f) => !((row.fields[f.name] || '').trim()));
}
let rowSeq = 0;

function confidencePct(c: number | null): string {
  return c === null || c === undefined ? 'not available' : `${Math.round(c * 100)}%`;
}

export default function DigitalTwinRemediationPage() {
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [description, setDescription] = useState('');
  const [rows, setRows] = useState<ChangeRow[]>([]);
  const [impactId, setImpactId] = useState('');
  const [lookupId, setLookupId] = useState('');

  useEffect(() => {
    try {
      setWs(window.sessionStorage.getItem('ic.ws') || '');
      setTwinId(window.sessionStorage.getItem('dt.twin') || '');
    } catch { /* storage unavailable */ }
  }, []);
  const pickWs = (v: string) => { setWs(v); setTwinId(''); try { window.sessionStorage.setItem('ic.ws', v); } catch { /* ignore */ } };
  const pickTwin = (v: string) => { setTwinId(v); try { window.sessionStorage.setItem('dt.twin', v); } catch { /* ignore */ } };

  const wsList = useQuery({ queryKey: ['dt', 'workspaces'], queryFn: () => workspacesApi.list() });
  useEffect(() => { if (!ws && wsList.data?.workspaces?.length) pickWs(wsList.data.workspaces[0].workspace_id); }, [ws, wsList.data]);

  const twins = useQuery({
    queryKey: ['dt', ws, 'models'],
    queryFn: () => digitalTwinApi.listModels(ws, { limit: 200 }),
    enabled: Boolean(ws),
  });
  useEffect(() => { if (ws && !twinId && twins.data?.items?.length) pickTwin(twins.data.items[0].twin_id); }, [ws, twinId, twins.data]);

  const createImpact = useMutation({
    mutationFn: () =>
      digitalTwinRemediationApi.createImpact(ws, {
        twin_id: twinId,
        candidate_description: description,
        proposed_changes: rows.map(rowToChange),
      }),
    onSuccess: (impact) => setImpactId(impact.impact_id),
  });

  const impact = useQuery({
    queryKey: ['dt', ws, 'remediation-impact', impactId],
    queryFn: () => digitalTwinRemediationApi.getImpact(ws, impactId),
    enabled: Boolean(ws && impactId),
  });

  const candidates = useQuery({
    queryKey: ['dt', ws, twinId, 'remediation-candidates'],
    queryFn: () => digitalTwinRemediationApi.listCandidates(ws, twinId),
    enabled: Boolean(ws && twinId),
  });

  const addRow = (op: string) => setRows((r) => [...r, { id: String(rowSeq++), op, fields: {} }]);
  const removeRow = (id: string) => setRows((r) => r.filter((x) => x.id !== id));
  const setField = (id: string, name: string, value: string) =>
    setRows((r) => r.map((x) => (x.id === id ? { ...x, fields: { ...x.fields, [name]: value } } : x)));
  const canSubmit = Boolean(ws && twinId && description.trim() && rows.length > 0 && !rows.some(rowIncomplete));

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'Remediation']}
        title="Remediation Impact Center"
        icon={Wrench}
        subtitle="Evaluates ONE specific remediation candidate's proposed changes through the same real before/after attack-path math the Simulation Studio uses (ReasoningService.simulate_whatif), then ranks every candidate evaluated so far for this twin."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => pickWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList.data?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Remediation evaluation flow"
        steps={[
          { label: 'Describe candidate', hint: 'What this remediation would actually change' },
          { label: 'Propose changes', hint: 'One structured apply_changes() row per change' },
          { label: 'Evaluate', hint: 'Real eliminated/introduced attack-path counts' },
          { label: 'Rank', hint: 'Every evaluated candidate for this twin, by net path reduction' },
        ]}
      />

      {!ws && <section className="tz-card"><EmptyBlock icon={Wrench} title="No workspace selected" text="Pick a workspace above." /></section>}

      {ws && (
        <Card title="Digital twin" icon={Layers}>
          {twins.isLoading ? (
            <PanelSkeleton rows={2} title={false} />
          ) : !twins.data?.items?.length ? (
            <EmptyBlock icon={Layers} title="No digital twins in this workspace" text="Create one under Digital Twin > Models first." />
          ) : (
            <label className="flex items-center gap-2 text-sm">Twin
              <select aria-label="Digital twin" value={twinId} onChange={(e) => pickTwin(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
                {twins.data.items.map((t: DtTwin) => <option key={t.twin_id} value={t.twin_id}>{t.name} ({t.twin_type})</option>)}
              </select>
            </label>
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Evaluate a remediation candidate" icon={PlusCircle} sub="candidate_description + proposed_changes (TwinRemediationImpactService.evaluate)">
          <label className="flex flex-col gap-1 text-sm" style={{ marginBottom: 10 }}>
            Candidate description
            <textarea
              className="tz-input"
              rows={2}
              placeholder="e.g. Patch CVE-2024-xxxx on the public web tier and remove its direct network path to the database tier"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>
          <div className="flex flex-wrap gap-2" style={{ marginBottom: 10 }}>
            {OPS.map((op) => (
              <button key={op} type="button" className="tz-btn" onClick={() => addRow(op)}>+ {op.replace(/_/g, ' ')}</button>
            ))}
          </div>
          {!rows.length && <EmptyBlock icon={PlusCircle} title="No changes added yet" text="Add at least one change row using the buttons above." />}
          <div className="an-stack" style={{ gap: 10 }}>
            {rows.map((row) => (
              <div key={row.id} className="an-item">
                <div className="an-item-head">
                  <span className="an-item-title">{row.op.replace(/_/g, ' ')}</span>
                  <button type="button" className="tz-btn" onClick={() => removeRow(row.id)} aria-label="Remove this change"><XCircle /></button>
                </div>
                <div className="flex flex-wrap gap-2" style={{ marginTop: 6 }}>
                  {(OP_FIELDS[row.op] || []).map((f) => (
                    <label key={f.name} className="flex flex-col gap-1 text-xs text-text-secondary" style={{ minWidth: 180 }}>
                      {f.label}
                      <input className="tz-input" placeholder={f.placeholder} value={row.fields[f.name] || ''} onChange={(e) => setField(row.id, f.name, e.target.value)} />
                    </label>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 12 }}>
            <button type="button" className="tz-btn" disabled={!canSubmit || createImpact.isPending} onClick={() => createImpact.mutate()}>
              {createImpact.isPending ? 'Evaluating...' : 'Evaluate impact'}
            </button>
            {createImpact.isError && <ErrorBlock title="Evaluation failed" message={errMsg(createImpact.error, 'Unknown error')} />}
          </div>
        </Card>
      )}

      <Card title="Open an existing impact evaluation" icon={Search} sub="Look up by impact_id">
        <div className="flex items-center gap-2">
          <input className="tz-input" placeholder="impact_id" value={lookupId} onChange={(e) => setLookupId(e.target.value)} style={{ maxWidth: 320 }} />
          <button type="button" className="tz-btn" disabled={!lookupId} onClick={() => setImpactId(lookupId)}>Open</button>
        </div>
      </Card>

      {impactId && (
        <Card title={`Impact ${impactId}`} icon={ShieldCheck}>
          {impact.isLoading && <PanelSkeleton rows={4} />}
          {impact.isError && <ErrorBlock title="Could not load this impact evaluation" message={errMsg(impact.error, 'Unknown error')} onRetry={() => impact.refetch()} />}
          {impact.data && (
            <ImpactDetail impact={impact.data} />
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Remediation candidate ranking" icon={ListOrdered} sub="RemediationPrioritizationService.rank over every impact evaluated so far for this twin">
          {candidates.isLoading && <PanelSkeleton rows={4} />}
          {candidates.isError && <ErrorBlock title="Could not load the ranking" message={errMsg(candidates.error, 'Unknown error')} onRetry={() => candidates.refetch()} />}
          {candidates.data && <CandidateRanking ranking={candidates.data} />}
        </Card>
      )}

      <Callout tone="amber">
        Comparing several selected candidates side-by-side is not available here: <code>compare_candidates</code> exists only as a method on
        <code> TwinRemediationImpactService</code> in the backend - no route in <code>siorf/api/routers/digital_twin.py</code> exposes it today
        (no <code>/remediation/candidates/compare</code> or equivalent). The ranking above, from the real <code>/remediation/candidates</code> route, is
        the closest available multi-candidate view.
      </Callout>
    </div>
  );
}

function ImpactDetail({ impact }: { impact: DtRemediationImpact }) {
  const s = impact.reduced_exposure_summary;
  return (
    <>
      <p className="an-item-sub">{impact.candidate_description}</p>
      <div className="tz-strip" aria-label="Impact summary">
        <div className="tz-strip-cell"><span className="tz-muted">Paths before</span><b>{s?.paths_before ?? '-'}</b></div>
        <div className="tz-strip-cell"><span className="tz-muted">Paths after</span><b>{s?.paths_after ?? '-'}</b></div>
        <div className="tz-strip-cell"><span className="tz-muted">Eliminated</span><b>{s?.eliminated ?? '-'}</b></div>
        <div className="tz-strip-cell"><span className="tz-muted">Introduced</span><b>{s?.introduced ?? '-'}</b></div>
        <div className="tz-strip-cell"><span className="tz-muted">Confidence</span><b>{confidencePct(impact.confidence)}</b></div>
        <div className="tz-strip-cell"><span className="tz-muted">Created</span><RelTime value={impact.created_at} seconds /></div>
      </div>
      <p className="an-item-sub" style={{ fontSize: 11, marginTop: 6 }}>{s?.method}</p>
      {impact.affected_asset_ids.length > 0 && (
        <>
          <p className="an-section-title" style={{ marginTop: 10 }}>Affected assets ({impact.affected_asset_ids.length})</p>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
            {impact.affected_asset_ids.map((id) => <Tag key={id} title={id}>{id.slice(0, 8)}</Tag>)}
          </div>
        </>
      )}
      {impact.addressed_finding_ids.length > 0 && (
        <>
          <p className="an-section-title" style={{ marginTop: 10 }}>Addressed findings ({impact.addressed_finding_ids.length})</p>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
            {impact.addressed_finding_ids.map((id) => <Tag key={id} title={id}>{id.slice(0, 8)}</Tag>)}
          </div>
        </>
      )}
      {impact.methodology && (
        <Callout tone="amber">
          <p>{impact.methodology.baseline_scope}</p>
          <p style={{ marginTop: 4 }}>Confidence: {impact.methodology.confidence}</p>
        </Callout>
      )}
    </>
  );
}

function CandidateRanking({ ranking }: { ranking: DtRemediationRanking }) {
  if (ranking.status === 'insufficient_data') {
    return <EmptyBlock icon={ListOrdered} title="Ranking not available" text={ranking.reason} />;
  }
  if (!ranking.ranked_items.length) {
    return <EmptyBlock icon={ListOrdered} title="No candidates ranked" />;
  }
  return (
    <div className="an-table-wrap">
      <table className="tz-table is-min-640">
        <thead>
          <tr>
            <th>Rank</th>
            <th>Candidate</th>
            <th>Score</th>
            <th>Factors</th>
          </tr>
        </thead>
        <tbody>
          {ranking.ranked_items.map((item) => (
            <tr key={item.impact_id_or_description} className="tz-row">
              <td>{item.rank}</td>
              <td style={{ maxWidth: 320 }}><span className="tz-ellipsis" title={item.candidate_description ?? ''}>{item.candidate_description || item.impact_id_or_description}</span></td>
              <td>{item.score ?? 'not available'}</td>
              <td>
                <details>
                  <summary style={{ cursor: 'pointer', fontSize: 12 }}>{item.factors.length} factor(s)</summary>
                  <CodeBlock code={JSON.stringify(item.factors, null, 2)} maxHeight={200} />
                </details>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
