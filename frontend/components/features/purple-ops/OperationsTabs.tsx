'use client';

/** Validation center, gap center, effectiveness analytics, continuous validation and reports. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { Panel } from '@/components/console';
import { campaignsApi } from '@/lib/api/campaigns';
import { workspacesApi } from '@/lib/api/workspaces';
import { Row, download, purpleOps } from '@/lib/api/purple-ops';
import { Action, Code, Empty, Form, H, Loaded, Split, Status, Table, Trend, fmt, inputCls, pct, secs, useGet, useOptions, usePurple } from './kit';

const TEMPLATE = JSON.stringify({ attack_techniques: ['T1110'], non_destructive: true, timeout_s: 900, required_control_categories: ['siem'], method: { kind: 'manual_action', instructions: 'Describe the approved, non-destructive action.' }, expected: { events: [{ id: 'logon', category: 'authentication', match: { outcome: 'failure' } }], detections: [{ id: 'alert', external_rule_id: 'RULE-ID' }], max_detection_latency_s: 300 } }, null, 2);

function useCampaignOptions(ws: string): [string, string][] {
  const q = useQuery({ queryKey: ['px', ws, 'all-campaigns'], queryFn: () => campaignsApi.list(ws) });
  return (q.data?.items ?? []).map((c) => [c.campaign_id, `${c.name} (${c.status})`]);
}

export function ValidationCenter({ ws, initial }: { ws: string; initial?: string }) {
  const [sel, setSel] = useState<string | null>(initial ?? null);
  const [status, setStatus] = useState('');
  const scenarios = useGet(ws, 'validation-scenarios', { limit: 200 });
  const list = useGet(ws, 'validations', { execution_status: status });
  const opts = useOptions(ws);
  const templates = useGet(ws, 'validation-scenario-templates');
  const [template, setTemplate] = useState('');
  const [openScenario, setOpenScenario] = useState<string | null>(null);
  const [base, setBase] = useState<Row | null>(null);
  const chosen: Row | undefined = base ?? (templates.data?.items ?? []).find((t: Row) => t.name === template);
  const campaigns = useCampaignOptions(ws);
  const { canWrite } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Validations">
            <select aria-label="Execution status filter" className={`${inputCls} mb-2`} value={status} onChange={(e) => setStatus(e.target.value)}><option value="">All</option>{['NOT_STARTED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED', 'POLICY_BLOCKED'].map((s) => <option key={s}>{s}</option>)}</select>
            <Loaded q={list}>{(d) => <Table rowKey="validation_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.validation_id)} cols={[['Scenario', (r) => `${r.scenario_key} v${r.scenario_version}`], ['Execution', (r) => <Status v={r.execution_status} />], ['Telemetry', (r) => <Status v={r.telemetry_status} />], ['Detection', (r) => <Status v={r.detection_status} />], ['Created', (r) => fmt(r.created_at)]]} />}</Loaded>
            <H>New validation</H>
            <Form submit="Create validation" disabled={!canWrite} why="Requires purple:write and a campaign operator role." run={(v) => purpleOps.post(ws, 'validations', { ...v, context: Object.fromEntries(['host', 'user_name', 'src_ip'].filter((k) => v[k]).map((k) => [k, v[k]])), host: undefined, user_name: undefined, src_ip: undefined })} onDone={(r) => setSel(r.validation_id)}
              fields={[{ name: 'campaign_id', label: 'Campaign', type: 'select', required: true, options: campaigns }, { name: 'scenario_id', label: 'Approved scenario', type: 'select', required: true, options: (scenarios.data?.items ?? []).filter((s: Row) => s.status === 'approved').map((s: Row) => [s.scenario_id, `${s.name} v${s.version}`] as [string, string]) }, { name: 'target', label: 'Target (checked against campaign scope)', required: true }, { name: 'control_ids', label: 'Security controls', type: 'multi', options: opts.controls }, { name: 'asset_id', label: 'Asset', type: 'select', options: opts.assets }, { name: 'module_result_id', label: 'Module result id (external_module scenarios)' }, { name: 'host', label: 'Expected host' }, { name: 'user_name', label: 'Expected user' }, { name: 'src_ip', label: 'Expected source address' }]} />
          </Panel>
          <Panel title="Scenario library">
            <Loaded q={scenarios}>{(d) => <Table rowKey="scenario_id" rows={d.items} selected={openScenario} onSelect={(s) => setOpenScenario(s.scenario_id)} cols={[['Scenario', (s) => `${s.name} v${s.version}`], ['Category', (s) => s.category.replace(/_/g, ' ')], ['Status', (s) => <Status v={s.status} />], ['', (s) => s.status === 'draft' ? <Action label="Approve" disabled={!canWrite} run={() => purpleOps.post(ws, `validation-scenarios/${s.scenario_id}/decision`, { decision: 'approve' })} /> : s.status === 'approved' && <Action label="Retire" disabled={!canWrite} run={() => purpleOps.post(ws, `validation-scenarios/${s.scenario_id}/decision`, { decision: 'retire' })} />]]} />}</Loaded>
            {openScenario && <ScenarioDetail key={openScenario} ws={ws} id={openScenario} onNewVersion={(s) => { setTemplate(''); setBase(s); }} />}
            <H>New scenario or version</H>
            <select aria-label="Start from a template" className={`${inputCls} w-full`} value={template} onChange={(e) => { setBase(null); setTemplate(e.target.value); }}><option value="">Start from a template (replace every REPLACE_ value)</option>{(templates.data?.items ?? []).map((t: Row) => <option key={t.name} value={t.name}>{t.name}</option>)}</select>
            {base && <p role="status" className="text-xs text-text-secondary">Prefilled from {base.name} v{base.version}. Saving creates the next draft version of key {base.scenario_key}.</p>}
            <Form key={base?.scenario_id ?? template} submit="Save draft" disabled={!canWrite} run={(v) => purpleOps.post(ws, 'validation-scenarios', v)} fields={[{ name: 'key', label: 'Key', required: true, initial: base?.scenario_key },{ name: 'name', label: 'Scenario name', required: true, initial: chosen?.name }, { name: 'category', label: 'Category', type: 'select', required: true, initial: chosen?.category, options: ['authentication_telemetry', 'account_lifecycle', 'identity_policy', 'endpoint_telemetry', 'network_monitoring', 'dns_monitoring', 'firewall_policy', 'cloud_audit_logging', 'application_logging', 'alert_routing', 'detection_rule_matching', 'incident_response', 'control_health'] }, { name: 'objective', label: 'Objective', required: true, initial: chosen?.objective }, { name: 'definition', label: 'Definition and expected outcomes (JSON)', type: 'json', rows: 14, initial: chosen ? JSON.stringify(chosen.definition, null, 2) : TEMPLATE, required: true }]} />
          </Panel>
        </>
      }
      detail={sel ? <ValidationDetail key={sel} ws={ws} id={sel} /> : <GlassCard><Empty>Select a validation.</Empty></GlassCard>}
    />
  );
}

function ScenarioDetail({ ws, id, onNewVersion }: { ws: string; id: string; onNewVersion: (s: Row) => void }) {
  const q = useGet(ws, `validation-scenarios/${id}`);
  const { canWrite } = usePurple();
  return (
    <div className="mt-2 rounded border border-veil/15 p-2">
      <Loaded q={q}>
        {(s) => (
          <>
            <p className="flex flex-wrap gap-2 text-sm"><b>{s.name} v{s.version}</b><Status v={s.status} /></p>
            <p className="text-sm">{s.objective}</p>
            <p className="break-all text-xs text-text-secondary">Key {s.scenario_key} · created by {s.created_by} on {fmt(s.created_at)} · {s.decided_by ? `decided by ${s.decided_by} on ${fmt(s.decided_at)}${s.decision_note ? `: ${s.decision_note}` : ''}` : 'no decision yet'} · definition sha256 {s.definition_sha256}</p>
            <Code value={s.definition} />
            <button type="button" className="mt-1 text-xs text-accent hover:underline disabled:opacity-40" disabled={!canWrite} onClick={() => onNewVersion(s)}>Start a new version from this</button>
          </>
        )}
      </Loaded>
    </div>
  );
}

function Outcomes({ ws, id }: { ws: string; id: string }) {
  const [open, setOpen] = useState(false);
  const q = useGet(ws, open ? `validations/${id}/outcomes` : null);
  return (
    <Panel title="Outcome record">
      {!open ? <button type="button" className="text-sm text-accent hover:underline" onClick={() => setOpen(true)}>Load outcome record</button> : (
        <Loaded q={q}>
          {(o) => (
            <>
              <p className="text-xs text-text-secondary">Scenario version {o.scenario_version} · marker <code>{o.marker}</code> · {o.result ? 'evaluated' : 'not evaluated yet'}</p>
              <p className="flex flex-wrap gap-2 text-sm">{['execution', 'telemetry', 'detection', 'prevention', 'response'].map((k) => <span key={k}>{k} <Status v={o[`${k}_status`]} /></span>)}</p>
              <button type="button" className="mt-1 text-sm text-accent hover:underline" onClick={() => download(JSON.stringify(o, null, 2), `validation-${id}-outcomes.json`)}>Download JSON</button>
              <details className="text-xs"><summary>Full record</summary><Code value={o} /></details>
            </>
          )}
        </Loaded>
      )}
    </Panel>
  );
}

function ValidationDetail({ ws, id }: { ws: string; id: string }) {
  const q = useGet(ws, `validations/${id}`);
  const corr = useGet(ws, `validations/${id}/correlations`);
  const evidence = useGet(ws, `validations/${id}/evidence`);
  const { canWrite } = usePurple();
  return (
    <Loaded q={q}>
      {(v) => {
        const exp = v.definition.expected;
        const observed = v.result?.expected ?? {};
        const rows = [...exp.events.map((e: Row) => ({ ...e, kind: 'event' })), ...exp.detections.map((e: Row) => ({ ...e, kind: 'alert' }))];
        const running = v.execution_status === 'RUNNING';
        return (
          <>
            <Panel title="Validation">
              <p className="flex flex-wrap gap-2 text-sm">Execution <Status v={v.execution_status} /> Telemetry <Status v={v.telemetry_status} /> Detection <Status v={v.detection_status} /> Prevention <Status v={v.prevention_status} /> Response <Status v={v.response_status} /></p>
              {v.status_reason && <p role="alert" className="text-sm text-red-300">{v.status_reason}</p>}
              <p className="text-xs">Marker (include in the test action when possible): <code>{v.marker}</code></p>
              <p className="text-xs text-text-secondary">Method: {v.definition.method.kind.replace(/_/g, ' ')} · {v.definition.method.instructions}</p>
              <p className="text-xs text-text-secondary">Window: {fmt(v.started_at)} to {fmt(v.window_end)}</p>
              <div className="mt-2 flex flex-wrap gap-2">
                <Action label="Start" disabled={!canWrite || !['NOT_STARTED', 'POLICY_BLOCKED'].includes(v.execution_status)} run={() => purpleOps.post(ws, `validations/${id}/start`)} />
                <Action label="Evaluate now" disabled={!canWrite || !['RUNNING', 'COMPLETED'].includes(v.execution_status)} run={() => purpleOps.post(ws, `validations/${id}/evaluate`, { close_window: false })} />
                <Action label="Close window and evaluate" disabled={!canWrite || !running} run={() => purpleOps.post(ws, `validations/${id}/evaluate`, { close_window: true })} />
              </div>
              {(running || v.execution_status === 'NOT_STARTED') && <Form submit="Stop validation" disabled={!canWrite} run={(x) => purpleOps.post(ws, `validations/${id}/finish`, x)} fields={[{ name: 'outcome', label: 'Outcome', type: 'select', required: true, options: ['CANCELLED', 'FAILED'] }, { name: 'reason', label: 'Reason', required: true }]} />}
            </Panel>
            <Panel title="Expected versus observed">
              <Table rowKey="id" rows={rows} cols={[['Expected', (r) => `${r.kind}: ${r.id}`], ['Criteria', (r) => <code className="text-xs">{JSON.stringify({ category: r.category, rule: r.external_rule_id ?? r.rule_id, ...r.match })}</code>], ['Observed', (r) => (!v.result ? 'not evaluated' : observed[r.id]?.observed ? `yes (${observed[r.id].matches})` : observed[r.id]?.needs_review ? 'needs review' : 'no')]]} />
              {exp.prevention && <p className="text-sm">Prevention expected: <code>{JSON.stringify(exp.prevention.match)}</code> → <Status v={v.prevention_status} /></p>}
              {exp.response && <p className="text-sm">Response expected: {exp.response.actions.join(', ')} within {exp.response.max_minutes} min → <Status v={v.response_status} /></p>}
              {v.result && <><ul className="mt-2 list-disc pl-5 text-xs text-text-secondary">{v.result.reasons.map((r: string) => <li key={r}>{r}</li>)}</ul><H>Latency</H><Table rowKey="name" rows={Object.entries(v.result.latency as Row).filter(([k]) => k !== 'timestamps').map(([name, m]) => ({ name, ...(m as Row) }))} cols={[['Measure', (r) => r.name.replace(/_/g, ' ')], ['Value', (r) => secs(r)], ['Formula / reason', (r) => r.unavailable ?? r.formula]]} /><p className="text-xs text-text-secondary">Clock uncertainty ±{v.result.clock_uncertainty_s} s</p></>}
              <H>Response records (attested)</H>
              <Table rowKey="mark_id" rows={v.marks} empty="None recorded." cols={[['Kind', (m) => m.kind], ['At', (m) => fmt(m.occurred_at)], ['Reference', (m) => m.reference], ['By', (m) => m.recorded_by]]} />
              <Form submit="Record response step" disabled={!canWrite || v.started_at === null} run={(x) => purpleOps.post(ws, `validations/${id}/marks`, { ...x, occurred_at: x.occurred_at ?? Math.floor(Date.now() / 1000) })} fields={[{ name: 'kind', label: 'Step', type: 'select', required: true, options: ['alert_delivered', 'delivery_failed', 'acknowledged', 'response_started', 'response_completed', 'contained', 'no_response'] }, { name: 'occurred_at', label: 'Unix time (empty = now)', type: 'number' }, { name: 'reference', label: 'Ticket or case reference', required: true }]} />
            </Panel>
            <Panel title="Correlation (analyst review)">
              <Table rowKey="correlation_id" rows={corr.data?.items} empty="No matching event." cols={[['Expected', (c) => c.expected_id], ['Confidence', (c) => <Status v={c.confidence} />], ['Basis', (c) => c.basis.join('; ')], ['Event', (c) => `${fmt(c.event.event_time)} ${c.event.host ?? ''} ${c.event.event_type}`], ['Decision', (c) => c.review_status], ['', (c) => <span className="flex gap-1">{(['confirm', 'reject'] as const).map((d) => <Action key={d} label={d === 'confirm' ? 'Confirm' : 'Reject'} disabled={!canWrite} run={() => { const reason = window.prompt(`Reason to ${d} this correlation`); return reason ? purpleOps.post(ws, `validations/${id}/correlations/${c.correlation_id}/review`, { decision: d, reason }) : Promise.reject(new Error('A reason is required')); }} />)}</span>]]} />
            </Panel>
            <Outcomes ws={ws} id={id} />
            <Panel title="Evidence">
              <Loaded q={evidence}>{(e) => (<>{e.error && <p role="alert" className="text-sm text-red-300">{e.error}</p>}{e.artifact ? <p className="text-sm">Artifact <a className="text-accent" href="/evidence-intel">{e.artifact.artifact_id}</a> ({e.artifact.name})</p> : <Empty>No evidence package yet.</Empty>}<Table rowKey="event_id" rows={e.source_events} cols={[['Event', (r) => r.event_id], ['Source id', (r) => r.source_event_id ?? '-'], ['SHA-256 of original', (r) => <code className="text-xs">{r.raw_sha256}</code>]]} /></>)}</Loaded>
            </Panel>
          </>
        );
      }}
    </Loaded>
  );
}

export function GapCenter({ ws, initialStatus }: { ws: string; initialStatus?: string }) {
  const [f, setF] = useState({ status: initialStatus ?? '', severity: '', technique_id: '', asset_id: '', control_id: '' });
  const [sel, setSel] = useState<string | null>(null);
  const list = useGet(ws, 'gaps', f);
  const controls = useGet(ws, 'controls');
  const opts = useOptions(ws);
  const [maintained, setMaintained] = useState<Row | null>(null);
  const { canAdmin } = usePurple();
  const text = (k: keyof typeof f, label: string) => <input aria-label={label} placeholder={label} className={inputCls} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} />;
  const pick = (k: keyof typeof f, label: string, options: [string, string][]) => <select aria-label={label} className={inputCls} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })}><option value="">{label}: all</option>{options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>;
  return (
    <Split
      list={
        <Panel title="Detection gaps">
          <div className="mb-2 flex flex-wrap gap-2">
            {pick('status', 'Status', ['candidate', 'open', 'triaged', 'assigned', 'remediation_in_progress', 'ready_for_retest', 'retest_running', 'verified_fixed', 'closed', 'dismissed'].map((s) => [s, s.replace(/_/g, ' ')]))}
            {pick('severity', 'Severity', ['high', 'medium', 'low'].map((s) => [s, s]))}
            {pick('control_id', 'Control', (controls.data?.items ?? []).map((c: Row) => [c.control_id, c.name]))}
            {text('technique_id', 'Technique')}{pick('asset_id', 'Asset', opts.assets)}
          </div>
          <Loaded q={list}>{(d) => <Table rowKey="gap_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.gap_id)} empty="No gap matches." cols={[['Category', (r) => r.category.replace(/_/g, ' ')], ['Technique', (r) => r.technique_id ?? '-'], ['Severity', (r) => <Status v={r.severity} />], ['Status', (r) => <><Status v={r.status} />{r.regression ? ' regression' : ''}</>], ['Seen', (r) => r.occurrences], ['Owner', (r) => r.owner ?? '-']]} />}</Loaded>
          <H>Maintenance</H>
          <p className="text-xs text-text-secondary">Reopens gaps whose approved exception has expired, and records stale-validation gaps for scenarios not completed within 90 days.</p>
          <div className="mt-1">
            <Action label="Run gap maintenance" disabled={!canAdmin} onDone={setMaintained}
              confirm="Run gap maintenance for this workspace? It can reopen closed gaps and create new ones."
              run={() => { setMaintained(null); return purpleOps.post(ws, 'gaps/maintenance'); }} />
            {!canAdmin && <p className="text-xs text-text-secondary">Requires purple:admin.</p>}
          </div>
          {maintained && <p role="status" className="mt-1 text-sm">{maintained.exceptions_reopened} expired exceptions reopened · {maintained.stale_validations} stale validations recorded.</p>}
        </Panel>
      }
      detail={sel ? <GapDetail key={sel} ws={ws} id={sel} /> : <GlassCard><Empty>Select a gap.</Empty></GlassCard>}
    />
  );
}

function GapDetail({ ws, id }: { ws: string; id: string }) {
  const q = useGet(ws, `gaps/${id}`);
  const ai = useGet(ws, 'ai/status');
  const [answer, setAnswer] = useState<Row | null>(null);
  const members = useQuery({ queryKey: ['px', ws, 'members'], queryFn: () => workspacesApi.getMembers(ws), retry: false });
  const rules = useGet(ws, 'rules', { limit: 500 });
  const { canWrite, canAdmin } = usePurple();
  return (
    <Loaded q={q}>
      {(g) => {
        // assignment and remediation have their own forms below; this covers the remaining manual transitions
        const next: Record<string, string[]> = { candidate: ['open', 'dismissed'], open: ['triaged'], verified_fixed: ['closed'] };
        const owners = (members.data ?? []).map((m) => [m.user_id, `${m.username ?? m.user_id} (${m.role})`] as [string, string]);
        const ready = g.status === 'remediation_in_progress';
        return (
          <>
            <Panel title={g.category.replace(/_/g, ' ')}>
              <p className="flex gap-2 text-sm"><Status v={g.status} /><Status v={g.severity} /> confidence {g.confidence}</p>
              <p className="text-sm">Expected: {g.expected}<br />Observed: {g.observed}</p>
              <p className="text-sm text-text-secondary">{g.recommendation}</p>
              <p className="text-xs text-text-secondary">Owner {g.owner ?? 'unassigned'} · rule {g.rule_id ? `${g.rule_id} v${g.rule_version}` : 'none linked'} · change reference {g.change_reference ?? 'none'}</p>
              {next[g.status] && (
                <>
                  <H>Move forward</H>
                  <Form key={`t${g.row_version}`} submit="Apply" disabled={!canWrite} why="Requires purple:write." run={(v) => purpleOps.post(ws, `gaps/${id}/transition`, v)}
                    fields={[{ name: 'status', label: 'Next status', type: 'select', required: true, options: next[g.status] }, { name: 'note', label: 'Note (required to dismiss or close)' }, { name: 'artifact_id', label: 'Evidence artifact id' }]} />
                </>
              )}
              {['open', 'triaged', 'assigned'].includes(g.status) && (
                <>
                  <H>{g.status === 'assigned' ? 'Reassign' : 'Assign'}</H>
                  <Form key={`a${g.row_version}:${owners.length}`} submit="Assign owner" disabled={!canWrite} why="Requires purple:write." run={(v) => purpleOps.post(ws, `gaps/${id}/assign`, v)}
                    fields={[owners.length ? { name: 'owner', label: 'Owner (workspace member)', type: 'select', required: true, options: owners } : { name: 'owner', label: 'Owner (user id of a workspace member)', required: true }]} />
                </>
              )}
              {(g.status === 'assigned' || ready) && (
                <>
                  <H>{ready ? 'Mark ready for retest' : 'Start remediation'}</H>
                  <Form key={`r${g.row_version}`} submit={ready ? 'Ready for retest' : 'Start remediation'} disabled={!canWrite} why="Requires purple:write."
                    run={(v) => purpleOps.post(ws, `gaps/${id}/remediation`, { ...v, ready_for_retest: ready })}
                    fields={[{ name: 'note', label: ready ? 'What was changed' : 'Remediation plan', type: 'textarea', rows: 2, required: ready }, { name: 'rule_id', label: 'Rule revision', type: 'select', options: (rules.data?.items ?? []).map((r: Row) => [r.rule_id, `${r.name} v${r.current_version}`] as [string, string]) }, { name: 'change_reference', label: 'Change approval reference' }, { name: 'artifact_id', label: 'Evidence artifact id' }]} />
                </>
              )}
              {g.status === 'ready_for_retest' && <p className="mt-2 text-xs text-text-secondary">Create a retest to verify the fix.</p>}
              <div className="mt-2"><Action label="Create retest" disabled={!canWrite || g.status !== 'ready_for_retest'} run={() => purpleOps.post(ws, `gaps/${id}/retest`)} /></div>
              {['verified_fixed', 'closed', 'dismissed'].includes(g.status) && <Form submit="Reopen" disabled={!canWrite} run={(v) => purpleOps.post(ws, `gaps/${id}/reopen`, v)} fields={[{ name: 'note', label: 'Reason', required: true }]} />}
            </Panel>
            <Panel title="Before and after">
              <Table rowKey="validation_id" rows={[g.before, ...g.retests].filter(Boolean)} cols={[['Run', (r) => (r.gap_id === id ? 'retest' : 'original')], ['Ended', (r) => fmt(r.ended_at)], ['Telemetry', (r) => <Status v={r.telemetry_status} />], ['Detection', (r) => <Status v={r.detection_status} />], ['Prevention', (r) => <Status v={r.prevention_status} />], ['Evidence', (r) => r.evidence_artifact_id ?? 'none']]} />
              <H>History</H><Table rowKey="occurred_at" rows={g.history} cols={[['When', (h) => fmt(h.occurred_at)], ['Who', (h) => h.actor], ['Action', (h) => h.action], ['Note', (h) => h.note]]} />
              <H>Accepted-risk exception (needs a second person)</H>
              <Form submit="Request exception" disabled={!canWrite} run={(v) => purpleOps.post(ws, `gaps/${id}/exception`, { justification: v.justification, expires_at: Math.floor(Date.now() / 1000) + v.days * 86400 })} fields={[{ name: 'justification', label: 'Justification', required: true }, { name: 'days', label: 'Valid for days', type: 'number', required: true }]} />
              {g.exception_requested_by && !g.exception_approved_by && <Form submit="Approve exception" disabled={!canAdmin} run={(v) => purpleOps.post(ws, `gaps/${id}/exception/approve`, v)} fields={[{ name: 'note', label: 'Approval note', required: true }]} />}
            </Panel>
            <Panel title="AI assistance (drafts only)">
              <p className="text-xs text-text-secondary">{ai.data?.ready ? `Ready: ${ai.data.model}` : ai.data?.enabled === false ? 'Disabled for this workspace.' : ai.data?.reason ?? 'Checking'}</p>
              <div className="mt-1 flex flex-wrap gap-2">{['explain_gap', 'recommend_remediation', 'telemetry_requirements', 'draft_sigma'].map((t) => <Action key={t} label={t.replace(/_/g, ' ')} disabled={!canWrite || !ai.data?.ready} run={() => purpleOps.post(ws, `ai/${t}`, { entity_id: id })} onDone={setAnswer} />)}</div>
              {answer && <><p role="status" className="mt-2 text-xs text-amber-300">{answer.disclaimer}</p><Code value={answer} /></>}
            </Panel>
          </>
        );
      }}
    </Loaded>
  );
}

export function Analytics({ ws }: { ws: string }) {
  const overall = useGet(ws, 'effectiveness');
  const controls = useGet(ws, 'controls');
  const trends = useGet(ws, 'coverage/trends');
  const history = useGet(ws, 'validations', { execution_status: 'COMPLETED', limit: 100 });
  return (
    <div className="space-y-4">
      <Panel title="Overall">
        <Loaded q={overall}>
          {(e) => (
            <>
              <Table rowKey="name" rows={['detection', 'prevention', 'response', 'telemetry'].map((name) => ({ name, ...e[name] }))} cols={[['Measure', (r) => r.name], ['Success', (r) => pct(r)], ['Inconclusive', (r) => r.inconclusive], ['Not applicable', (r) => r.not_applicable ?? '-']]} />
              <H>Latency</H><Table rowKey="name" rows={Object.entries(e.latency ?? {}).map(([name, m]) => ({ name, ...(m as Row) }))} empty="No completed validation." cols={[['Measure', (r) => r.name.replace(/_/g, ' ')], ['Mean', (r) => secs(r)], ['Median', (r) => r.median ?? 'unavailable'], ['Samples', (r) => r.samples]]} />
              <p className="mt-2 text-sm">Composite: {e.composite.score ?? e.composite.reason} · validation coverage {e.validation_coverage.rate ?? 'no approved scenario'}% · evidence completeness {e.evidence_completeness ?? 'unavailable'}% · freshness {e.freshness ?? 'unavailable'}%</p>
              <details className="text-xs"><summary>Methodology and weights</summary><Code value={e.methodology} /></details>
            </>
          )}
        </Loaded>
      </Panel>
      <Panel title="Control comparison">{(controls.data?.items ?? []).length ? <div className="space-y-1">{(controls.data?.items ?? []).slice(0, 20).map((c: Row) => <ControlRow key={c.control_id} ws={ws} c={c} />)}</div> : <Empty>No control registered.</Empty>}</Panel>
      <Panel title="Latency of completed validations"><Trend title="Seconds" unit=" s" series={['detection', 'response']} points={[...(history.data?.items ?? [])].reverse().map((r: Row) => ({ at: r.ended_at, values: [r.result?.latency?.detection?.seconds, r.result?.latency?.time_to_respond?.seconds] }))} /></Panel>
      <Panel title="Coverage trend"><Trend title="Validated techniques" series={['validated']} points={(trends.data?.items ?? []).map((r: Row) => ({ at: r.taken_at, values: [r.data.summary.validated] }))} /></Panel>
      <Panel title="Coverage snapshots"><Table rowKey="snapshot_id" rows={trends.data?.items} empty="No snapshot yet." cols={[['Taken', (r) => fmt(r.taken_at)], ['Validated', (r) => `${r.data.summary.validated} / ${r.data.total}`]]} /></Panel>
      <Panel title="Historical results"><Table rowKey="validation_id" rows={history.data?.items} cols={[['Ended', (r) => fmt(r.ended_at)], ['Scenario', (r) => r.scenario_key], ['Detection', (r) => <Status v={r.detection_status} />], ['Prevention', (r) => <Status v={r.prevention_status} />], ['Detection latency', (r) => secs(r.result?.latency?.detection)], ['Response latency', (r) => secs(r.result?.latency?.time_to_respond)]]} /></Panel>
    </div>
  );
}

function ControlRow({ ws, c }: { ws: string; c: Row }) {
  const e = useGet(ws, `controls/${c.control_id}/effectiveness`);
  return <p className="border-t border-veil/10 py-1 text-sm"><b>{c.name}</b>: {e.data ? `detection ${pct(e.data.detection)}; prevention ${pct(e.data.prevention)}; telemetry ${pct(e.data.telemetry)}` : e.error ? 'unavailable' : 'loading'}</p>;
}

export function Continuous({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const list = useGet(ws, 'schedules');
  const one = useGet(ws, sel ? `schedules/${sel}` : null);
  const scenarios = useGet(ws, 'validation-scenarios', { status: 'approved', limit: 200 });
  const retests = useGet(ws, 'gaps', { status: 'ready_for_retest' });
  const campaigns = useCampaignOptions(ws);
  const opts = useOptions(ws);
  const { canWrite } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Scheduled validations">
            <p className="text-xs text-text-secondary">Only passive observation runs unattended (when the deployment enables the scheduler). Other methods wait for an analyst. Authorization is re-checked at every run.</p>
            <Loaded q={list}>{(d) => <Table rowKey="schedule_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.schedule_id)} cols={[['Name', (r) => r.name], ['Frequency', (r) => r.frequency], ['Approval', (r) => <Status v={r.status} />], ['Next', (r) => fmt(r.next_run_at)], ['', (r) => r.status === 'pending_approval' ? <Action label="Approve" disabled={!canWrite} run={() => purpleOps.post(ws, `schedules/${r.schedule_id}/approve`)} /> : <Action label={r.status === 'paused' ? 'Resume' : 'Pause'} disabled={!canWrite} run={() => purpleOps.post(ws, `schedules/${r.schedule_id}/${r.status === 'paused' ? 'resume' : 'pause'}`)} />]]} />}</Loaded>
          </Panel>
          <Panel title="New schedule">
            <Form submit="Create schedule" disabled={!canWrite} run={(v) => purpleOps.post(ws, 'schedules', v)} onDone={(r) => setSel(r.schedule_id)}
              fields={[{ name: 'name', label: 'Schedule name', required: true }, { name: 'campaign_id', label: 'Campaign', type: 'select', required: true, options: campaigns }, { name: 'scenario_id', label: 'Approved scenario', type: 'select', required: true, options: (scenarios.data?.items ?? []).map((s: Row) => [s.scenario_id, `${s.name} v${s.version}`] as [string, string]) }, { name: 'target', label: 'Target', required: true }, { name: 'frequency', label: 'Frequency', type: 'select', required: true, options: ['daily', 'weekly', 'monthly', 'on_change'] }, { name: 'triggers', label: 'Change triggers', type: 'multi', options: ['rule_change', 'connector_change', 'policy_change'] }, { name: 'control_ids', label: 'Security controls', type: 'multi', options: opts.controls }, { name: 'window_start_hour', label: 'Window start hour (UTC)', type: 'number' }, { name: 'window_end_hour', label: 'Window end hour (UTC)', type: 'number' }]} />
          </Panel>
        </>
      }
      detail={
        <>
          <Panel title="Execution and failure history">{sel ? <Loaded q={one}>{(s) => <Table rowKey="run_id" rows={s.runs} empty="Not run yet." cols={[['When', (r) => fmt(r.ran_at)], ['Outcome', (r) => <Status v={r.outcome} />], ['Detail', (r) => r.detail], ['Validation', (r) => r.validation_id ?? '-']]} />}</Loaded> : <Empty>Select a schedule.</Empty>}</Panel>
          <Panel title="Retests waiting"><Table rowKey="gap_id" rows={retests.data?.items} empty="No gap is waiting for a retest." cols={[['Gap', (r) => r.category.replace(/_/g, ' ')], ['Technique', (r) => r.technique_id ?? '-'], ['', (r) => <Action label="Create retest" disabled={!canWrite} run={() => purpleOps.post(ws, `gaps/${r.gap_id}/retest`)} />]]} /></Panel>
        </>
      }
    />
  );
}

export function Reports({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const list = useGet(ws, 'reports');
  const one = useGet(ws, sel ? `reports/${sel}` : null);
  const campaigns = useCampaignOptions(ws);
  const { canWrite } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Reports"><Loaded q={list}>{(d) => <Table rowKey="report_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.report_id)} cols={[['Title', (r) => r.title], ['Kind', (r) => r.kind.replace(/_/g, ' ')], ['Generated', (r) => fmt(r.created_at)]]} />}</Loaded></Panel>
          <Panel title="Generate a report">
            <Form submit="Generate" disabled={!canWrite} run={(v) => purpleOps.post(ws, 'reports', v)} onDone={(r) => setSel(r.report_id)} fields={[{ name: 'kind', label: 'Report kind', type: 'select', required: true, options: ['executive', 'technical', 'coverage', 'detection_engineering', 'control_effectiveness', 'gaps', 'remediation'] }, { name: 'title', label: 'Title', required: true }, { name: 'campaign_id', label: 'Campaign (optional)', type: 'select', options: campaigns }]} />
          </Panel>
        </>
      }
      detail={!sel ? <GlassCard><Empty>Select a report.</Empty></GlassCard> : (
        <Panel title="Report">
          <Loaded q={one}>
            {(r) => (
              <>
                <p className="text-sm">{r.title} · {r.integrity_ok ? 'content hash verified' : 'CONTENT HASH MISMATCH'}</p>
                <p className="break-all text-xs text-text-secondary">sha256 {r.body_sha256}</p>
                <div className="my-2 flex gap-2">{['pdf', 'json', 'csv'].map((f) => <Action key={f} label={`Download ${f.toUpperCase()}`} run={async () => download(await purpleOps.blob(ws, `reports/${r.report_id}/export`, { format: f }), `purple-report.${f}`)} />)}</div>
                <Code value={r.data} />
              </>
            )}
          </Loaded>
        </Panel>
      )}
    />
  );
}
