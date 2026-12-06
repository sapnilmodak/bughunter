'use client';

/** Detection engineering studio, security control center and telemetry explorer. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { campaignsApi } from '@/lib/api/campaigns';
import { usePermissions } from '@/components/features/platform-audit/shared';
import { GlassCard } from '@/components/ui/GlassCard';
import { Panel } from '@/components/console';
import { Row, purpleOps } from '@/lib/api/purple-ops';
import { Action, Code, Empty, Form, H, Highlighted, Loaded, Split, Status, Table, Trend, fmt, inputCls, pct, secs, useGet, useOptions, usePurple } from './kit';
import { ConnectorTools } from './ConnectorTools';

const CASE_KINDS: Record<string, string[]> = { sigma: ['events'], yara: ['text', 'file_b64'], suricata: ['pcap_b64'], opensearch: ['query_window'], esql: ['query_window'], eql: ['query_window'] };
const QUERY_FORMATS = ['opensearch', 'esql', 'eql'];
const CONTROL_CATEGORIES = ['siem', 'edr', 'xdr', 'ndr', 'ids', 'ips', 'firewall', 'waf', 'identity', 'cloud', 'email', 'endpoint', 'dlp', 'os', 'container', 'kubernetes'];
const DEPLOYMENTS = ['on_prem', 'cloud', 'saas', 'hybrid', 'agent'];

export function DetectionStudio({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const [f, setF] = useState({ format: '', lifecycle: '', q: '' });
  const list = useGet(ws, 'rules', f);
  const { canWrite } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Detection rules">
            <div className="mb-2 flex flex-wrap gap-2">
              <input aria-label="Search rules" placeholder="Search name" className={inputCls} value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} />
              <select aria-label="Format filter" className={inputCls} value={f.format} onChange={(e) => setF({ ...f, format: e.target.value })}><option value="">All formats</option>{Object.keys(CASE_KINDS).map((x) => <option key={x}>{x}</option>)}</select>
              <select aria-label="Lifecycle filter" className={inputCls} value={f.lifecycle} onChange={(e) => setF({ ...f, lifecycle: e.target.value })}><option value="">All states</option>{['draft', 'review_required', 'approved', 'tested', 'deployment_approved', 'deployed', 'monitoring', 'deprecated', 'archived'].map((x) => <option key={x}>{x}</option>)}</select>
            </div>
            <Loaded q={list}>{(d) => <Table rowKey="rule_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.rule_id)} cols={[['Rule', (r) => <>{r.name}{r.ai_generated ? ' (AI draft)' : ''}</>], ['Format', (r) => r.format], ['Version', (r) => r.current_version], ['State', (r) => <Status v={r.lifecycle} />], ['ATT&CK', (r) => r.techniques.join(', ') || '-']]} />}</Loaded>
          </Panel>
          <Panel title="New rule">
            <Form submit="Create draft" disabled={!canWrite} why="Requires purple:write." onDone={(r) => setSel(r.rule_id)}
              run={(v) => purpleOps.post(ws, 'rules', { name: v.name, format: v.format, content: v.content, metadata: { severity: v.severity, license: v.license, required_telemetry: v.telemetry ?? [], techniques: v.techniques ?? [] } })}
              fields={[{ name: 'name', label: 'Rule name', required: true }, { name: 'format', label: 'Rule format', type: 'select', required: true, options: Object.keys(CASE_KINDS) }, { name: 'content', label: 'Rule content', type: 'textarea', rows: 10, required: true }, { name: 'severity', label: 'Severity', type: 'select', options: ['info', 'low', 'medium', 'high', 'critical'] }, { name: 'license', label: 'License' }, { name: 'telemetry', label: 'Required telemetry', type: 'list' }, { name: 'techniques', label: 'Technique ids', type: 'list' }]} />
          </Panel>
        </>
      }
      detail={sel ? <RuleDetail key={sel} ws={ws} id={sel} /> : <GlassCard><Empty>Select a rule.</Empty></GlassCard>}
    />
  );
}

function RuleDetail({ ws, id }: { ws: string; id: string }) {
  const rule = useGet(ws, `rules/${id}`);
  const cases = useGet(ws, `rules/${id}/cases`);
  const runs = useGet(ws, `rules/${id}/test-runs`);
  const versions = useGet(ws, `rules/${id}/versions`);
  const connectors = useGet(ws, 'connectors');
  const controls = useGet(ws, 'controls');
  const [cmp, setCmp] = useState<{ a: string; b: string }>({ a: '', b: '' });
  const [connector, setConnector] = useState('');
  const diff = useGet(ws, cmp.a && cmp.b ? `rules/${id}/compare` : null, { from_version: cmp.a, to_version: cmp.b });
  const { canWrite, canAdmin } = usePurple();
  const canReadEvidence = usePermissions().has('evidence:read');
  return (
    <Loaded q={rule}>
      {(r) => {
        const latest = r.deployments[0];
        return (
          <>
            <Panel title={r.name}>
              <p className="flex flex-wrap gap-2 text-sm"><Status v={r.lifecycle} /><Status v={r.validation_status} /> version {r.current_version} · owner {r.owner}</p>
              <Highlighted text={r.content} />
              <div className="mt-2 flex flex-wrap gap-2">
                {QUERY_FORMATS.includes(r.format) && <select aria-label="Validation connector" className={inputCls} value={connector} onChange={(e) => setConnector(e.target.value)}><option value="">Connector</option>{(connectors.data?.items ?? []).map((c: Row) => <option key={c.connector_id} value={c.connector_id}>{c.name}</option>)}</select>}
                <Action label="Validate syntax" disabled={!canWrite || !['draft', 'review_required'].includes(r.lifecycle)} run={() => purpleOps.post(ws, `rules/${id}/validate`, { connector_id: connector || null })} />
                <Action label="Request approval" disabled={!canWrite || !['draft', 'review_required'].includes(r.lifecycle)} run={() => purpleOps.post(ws, `rules/${id}/request-approval`, { connector_id: connector || null })} />
                <Action label="Run tests" disabled={!canWrite || r.validation_status !== 'valid'} run={() => purpleOps.post(ws, `rules/${id}/test`)} />
              </div>
              <p className="mt-1 text-xs text-text-secondary">Request approval validates the current version; only a version that passes waits for a reviewer.</p>
              {r.validation && <><H>{r.validation.valid ? 'Validation result' : 'Validation errors'}</H><Code value={r.validation} /></>}
            </Panel>
            <Panel title="Rule details">
              <p className="text-xs text-text-secondary">Severity {r.severity} · source {r.source ?? '-'} · license {r.license || '-'} · platforms {r.platforms.join(', ') || '-'} · required telemetry {r.required_telemetry.join(', ') || '-'}</p>
              {r.description && <p className="text-sm">{r.description}</p>}
              <details className="mt-1">
                <summary className="cursor-pointer text-sm text-accent">Edit details (content changes need a new version)</summary>
                <Form key={r.row_version} submit="Save details" disabled={!canWrite} why="Requires purple:write."
                  run={(v) => purpleOps.patch(ws, `rules/${id}`, { row_version: r.row_version, metadata: { name: v.name, severity: v.severity, owner: v.owner, description: v.description ?? '', source: v.source ?? '', license: v.license ?? '', platforms: v.platforms ?? [], required_telemetry: v.required_telemetry ?? [], techniques: v.techniques ?? [] } })}
                  fields={[{ name: 'name', label: 'Rule name', required: true, initial: r.name }, { name: 'description', label: 'Description', type: 'textarea', rows: 3, initial: r.description ?? '' }, { name: 'severity', label: 'Severity', type: 'select', required: true, options: ['info', 'low', 'medium', 'high', 'critical'], initial: r.severity }, { name: 'owner', label: 'Owner (user id)', required: true, initial: r.owner }, { name: 'source', label: 'Source', initial: r.source ?? '' }, { name: 'license', label: 'License', initial: r.license ?? '' }, { name: 'platforms', label: 'Platforms', type: 'list', initial: r.platforms.join(', ') }, { name: 'required_telemetry', label: 'Required telemetry', type: 'list', initial: r.required_telemetry.join(', ') }, { name: 'techniques', label: 'Technique ids', type: 'list', initial: r.techniques.join(', ') }]} />
              </details>
            </Panel>
            <Panel title="CVE mapping">
              <Form submit="Save CVE mapping" disabled={!canWrite}
                run={(v) => purpleOps.post(ws, `rules/${id}/cve-mappings`, {
                  cve_id: String(v.cve_id).trim().toUpperCase(), linked: v.operation === 'link',
                })}
                fields={[
                  { name: 'cve_id', label: 'CVE ID', required: true },
                  { name: 'operation', label: 'Action', type: 'select', options: [['link', 'Link'], ['unlink', 'Unlink']], initial: 'link', required: true },
                ]} />
            </Panel>
            <Panel title="Review and approval">
              <p className="text-xs text-text-secondary">The author of a version cannot review it or authorize its deployment.</p>
              <Form submit="Record review" disabled={!canWrite || r.lifecycle !== 'review_required'} why="Available when a validated version awaits review." run={(v) => purpleOps.post(ws, `rules/${id}/review`, v)} fields={[{ name: 'decision', label: 'Decision', type: 'select', required: true, options: ['approve', 'reject'] }, { name: 'note', label: 'Note' }]} />
              <H>Deployment (this platform does not push rules; a person deploys and attests)</H>
              <Form submit="Authorize deployment" disabled={!canAdmin || !['tested', 'deployed', 'monitoring'].includes(r.lifecycle)} why="Requires purple:admin and a passing test of this version." run={(v) => purpleOps.post(ws, `rules/${id}/approve-deployment`, v)} fields={[{ name: 'control_id', label: 'Target control', type: 'select', required: true, options: (controls.data?.items ?? []).map((c: Row) => [c.control_id, c.name] as [string, string]) }, { name: 'note', label: 'Change note' }]} />
              {latest?.status === 'approved' && <Form submit="Attest deployment" disabled={!canWrite} run={(v) => purpleOps.post(ws, `rules/${id}/deployments/${latest.deployment_id}/attest`, v)} fields={[{ name: 'external_rule_id', label: 'Rule id in the product', required: true }, { name: 'note', label: 'Attestation note', required: true }]} />}
              {latest && ['attested_unverified', 'verified'].includes(latest.status) && <div className="mt-2"><Action label="Verify from telemetry" disabled={!canWrite} run={() => purpleOps.post(ws, `rules/${id}/deployments/${latest.deployment_id}/verify`)} /></div>}
              <Table rowKey="deployment_id" rows={r.deployments} empty="No deployment." cols={[['Version', (d) => d.version], ['Status', (d) => <Status v={d.status} />], ['External id', (d) => d.external_rule_id ?? '-']]} />
              <H>Retire</H>
              <Form submit="Retire rule" disabled={!canWrite} run={(v) => purpleOps.post(ws, `rules/${id}/retire`, v)} fields={[{ name: 'state', label: 'New state', type: 'select', required: true, options: ['deprecated', 'archived'] }, { name: 'reason', label: 'Reason', required: true }]} />
            </Panel>
            <Panel title="Test datasets and match results">
              {r.format === 'sigma' && canReadEvidence && <Form submit="Attach synthetic fixture" disabled={!canWrite}
                run={(v) => purpleOps.post(ws, `rules/${id}/fixture-cases`, { evidence_id: v.evidence_id })}
                fields={[{ name: 'evidence_id', label: 'Generated fixture evidence ID', required: true }]} />}
              <Table rowKey="case_id" rows={cases.data?.items} empty="No test case. A rule needs at least one match and one no_match case." cols={[['Case', (c) => c.name], ['Expect', (c) => c.expect], ['Kind', (c) => c.kind], ['', (c) => <Action label="Remove" disabled={!canWrite} run={() => purpleOps.remove(ws, `rules/${id}/cases/${c.case_id}`)} />]]} />
              {QUERY_FORMATS.includes(r.format) && <Form submit="Add recorded window case" disabled={!canWrite} run={(v) => purpleOps.post(ws, `rules/${id}/cases`, { name: v.name, expect: v.expect, kind: 'query_window', data: { connector_id: v.connector_id, since: v.since, until: v.until } })}
                fields={[{ name: 'name', label: 'Case name', required: true }, { name: 'expect', label: 'Expected', type: 'select', required: true, options: ['match', 'no_match'] }, { name: 'connector_id', label: 'Connector', type: 'select', required: true, options: (connectors.data?.items ?? []).map((c: Row) => [c.connector_id, c.name] as [string, string]) }, { name: 'since', label: 'Recorded from', type: 'datetime', required: true }, { name: 'until', label: 'Recorded until', type: 'datetime', required: true }]} />}
              {!QUERY_FORMATS.includes(r.format) && <Form submit="Add test case" disabled={!canWrite}
                run={(v) => purpleOps.post(ws, `rules/${id}/cases`, { name: v.name, expect: v.expect, kind: v.kind, data: v.kind === 'events' ? JSON.parse(v.data) : v.data })}
                fields={[{ name: 'name', label: 'Case name', required: true }, { name: 'expect', label: 'Expected', type: 'select', required: true, options: ['match', 'no_match'] }, { name: 'kind', label: 'Kind', type: 'select', required: true, options: CASE_KINDS[r.format] }, { name: 'data', label: 'Data (JSON events, text, or base64)', type: 'textarea', required: true }]} />}
              <H>Runs</H>
              <Table rowKey="run_id" rows={runs.data?.items} empty="Not tested yet." cols={[['When', (x) => fmt(x.run_at)], ['Version', (x) => x.version], ['Result', (x) => <Status v={x.passed ? 'verified' : 'FAILED'} />], ['Engine', (x) => x.engine], ['Detail', (x) => <details><summary>matches</summary><Code value={x.results} /></details>]]} />
            </Panel>
            <Panel title="Versions">
              <Table rowKey="version" rows={versions.data?.items} cols={[['Version', (v) => v.version], ['By', (v) => v.created_by], ['Note', (v) => v.change_note], ['Review', (v) => v.review_decision ?? '-'], ['', (v) => v.version !== r.current_version && <Action label="Roll back" disabled={!canWrite} run={() => purpleOps.post(ws, `rules/${id}/rollback`, { to_version: v.version, row_version: r.row_version })} />]]} />
              <div className="mt-2 flex gap-2">
                {(['a', 'b'] as const).map((k) => <select key={k} aria-label={k === 'a' ? 'Compare from' : 'Compare to'} className={inputCls} value={cmp[k]} onChange={(e) => setCmp({ ...cmp, [k]: e.target.value })}><option value="">{k === 'a' ? 'From' : 'To'}</option>{(versions.data?.items ?? []).map((v: Row) => <option key={v.version} value={v.version}>v{v.version}</option>)}</select>)}
              </div>
              {diff.data && <div className="mt-2 grid gap-2 md:grid-cols-2">{[cmp.a, cmp.b].map((n) => <div key={n}><p className="text-xs">v{n}</p><Highlighted text={(versions.data?.items ?? []).find((v: Row) => String(v.version) === n)?.content ?? ''} /></div>)}<div className="md:col-span-2"><Code value={diff.data.identical ? 'identical' : diff.data.diff.join('\n')} /></div></div>}
              <H>New version</H>
              <Form key={r.row_version} submit="Save new version" disabled={!canWrite || r.lifecycle === 'archived'} run={(v) => purpleOps.post(ws, `rules/${id}/versions`, { ...v, row_version: r.row_version })} fields={[{ name: 'content', label: 'Content', type: 'textarea', rows: 10, initial: r.content, required: true }, { name: 'note', label: 'What changed' }]} />
              <H>Audit history</H><Table rowKey="occurred_at" rows={r.history} cols={[['When', (h) => fmt(h.occurred_at)], ['Who', (h) => h.actor], ['Action', (h) => h.action], ['Detail', (h) => h.detail]]} />
            </Panel>
          </>
        );
      }}
    </Loaded>
  );
}

export function ControlCenter({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const [conn, setConn] = useState<string | null>(null);
  const [inactive, setInactive] = useState(false);
  const list = useGet(ws, 'controls', { include_inactive: inactive || undefined });
  const connectors = useGet(ws, 'connectors');
  const compat = useGet(ws, 'connectors/compatibility');
  const one = useGet(ws, sel ? `controls/${sel}` : null);
  const eff = useGet(ws, sel ? `controls/${sel}/effectiveness` : null);
  const connector = useGet(ws, conn ? `connectors/${conn}` : null);
  const { canWrite, canAdmin } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Security controls">
            <label className="mb-2 flex items-center gap-2 text-xs text-text-secondary"><input type="checkbox" checked={inactive} onChange={(e) => setInactive(e.target.checked)} />Include deactivated controls</label>
            <Loaded q={list}>{(d) => <Table rowKey="control_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.control_id)} cols={[['Name', (r) => <>{r.name}{r.active ? '' : ' (deactivated)'}</>], ['Vendor / product', (r) => `${r.vendor} ${r.product}`], ['Integration', (r) => <Status v={r.integration_status} />], ['Health', (r) => <Status v={r.health_status} />], ['Assets', (r) => r.asset_count]]} />}</Loaded>
          </Panel>
          <Panel title="Register a control">
            <Form submit="Register" disabled={!canWrite} why="Requires purple:write." run={(v) => purpleOps.post(ws, 'controls', v)} onDone={(r) => setSel(r.control_id)}
              fields={[{ name: 'name', label: 'Control name', required: true }, { name: 'category', label: 'Category', type: 'select', required: true, options: CONTROL_CATEGORIES }, { name: 'vendor', label: 'Vendor', required: true }, { name: 'product', label: 'Product', required: true }, { name: 'product_version', label: 'Version' }, { name: 'deployment_type', label: 'Deployment', type: 'select', options: DEPLOYMENTS },{ name: 'telemetry_capabilities', label: 'Telemetry capabilities', type: 'list' }, { name: 'detection_types', label: 'Detection types', type: 'list' }, { name: 'prevention_types', label: 'Prevention types', type: 'list' }]} />
          </Panel>
          <Panel title="Connectors">
            <Loaded q={connectors}>{(d) => <Table rowKey="connector_id" rows={d.items} selected={conn} onSelect={(r) => setConn(r.connector_id)} cols={[['Name', (r) => r.name], ['Kind', (r) => r.kind], ['Verified', (r) => r.compatibility.replace(/_/g, ' ')], ['Health', (r) => <Status v={r.health_status} />]]} />}</Loaded>
            <Form submit="Add connector" disabled={!canAdmin} why="Requires purple:admin." onDone={(r) => setConn(r.connector_id)}
              run={(v) => purpleOps.post(ws, 'connectors', { name: v.name, kind: v.kind, control_id: v.control_id, record_format: v.record_format ?? 'ecs', config: v.config, secrets: Object.fromEntries(['username', 'password', 'api_key', 'bearer_token'].filter((k) => v[k]).map((k) => [k, v[k]])) })}
              fields={[{ name: 'name', label: 'Connector name', required: true }, { name: 'kind', label: 'Kind', type: 'select', required: true, options: ['opensearch', 'elasticsearch', 'generic_rest'] }, { name: 'config', label: 'Configuration (JSON: base_url, index or path, ca_pem)', type: 'json', required: true }, { name: 'record_format', label: 'Record format', type: 'select', options: ['ecs', 'generic', 'wazuh', 'suricata_eve', 'zeek'] }, { name: 'control_id', label: 'Control', type: 'select', options: (list.data?.items ?? []).map((c: Row) => [c.control_id, c.name] as [string, string]) }, { name: 'username', label: 'Username' }, { name: 'password', label: 'Password', type: 'password' }, { name: 'api_key', label: 'API key', type: 'password' }, { name: 'bearer_token', label: 'Bearer token', type: 'password' }]} />
            <H>Compatibility (what was actually tested)</H><Loaded q={compat}>{(c) => <Code value={c} />}</Loaded>
          </Panel>
        </>
      }
      detail={
        <>
          {conn && (
            <Panel title="Connector">
              <Loaded q={connector}>
                {(c) => (
                  <>
                    <p className="text-sm">{c.name} <Status v={c.health_status} /> {c.health_detail}</p>
                    <p className="text-xs text-text-secondary">Stored credentials: {c.secrets_set.join(', ') || 'none'} (values are never returned). Last sync {fmt(c.last_sync_at)}.</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Action label="Test connection" disabled={!canWrite} run={() => purpleOps.post(ws, `connectors/${c.connector_id}/test`)} />
                      <Action label="Synchronize now" disabled={!canWrite} run={() => purpleOps.post(ws, `connectors/${c.connector_id}/sync`)} />
                      <Action label={c.enabled ? 'Disable' : 'Enable'} disabled={!canAdmin} run={() => purpleOps.patch(ws, `connectors/${c.connector_id}`, { row_version: c.row_version, enabled: !c.enabled })} />
                    </div>
                    <H>Log</H><Table rowKey="occurred_at" rows={c.log} cols={[['When', (l) => fmt(l.occurred_at)], ['Operation', (l) => l.operation], ['Outcome', (l) => <Status v={l.outcome} />], ['Detail', (l) => l.detail]]} />
                  </>
                )}
              </Loaded>
            </Panel>
          )}
          {conn && connector.data && <ConnectorTools key={conn} ws={ws} id={conn} enabled={!!connector.data.enabled} />}
          {!sel ? <GlassCard><Empty>Select a control to see its health, coverage and validation history.</Empty></GlassCard> : (
            <>
              <Panel title="Control">
                <Loaded q={one}>
                  {(c) => (
                    <>
                      <p className="text-sm">{c.name} · {c.vendor} {c.product} {c.product_version ?? ''}</p>
                      <p className="text-xs text-text-secondary">{c.note}. Last data {fmt(c.last_sync_at)}; last validation {fmt(c.last_validation_at)}.</p>
                      <details className="mt-2">
                        <summary className="cursor-pointer text-sm text-accent">Edit registration</summary>
                        <Form key={c.row_version} submit="Save control" disabled={!canWrite} why="Requires purple:write."
                          run={(v) => purpleOps.patch(ws, `controls/${c.control_id}`, { row_version: c.row_version, name: v.name, category: v.category, vendor: v.vendor, product: v.product, product_version: v.product_version ?? '', deployment_type: v.deployment_type, telemetry_capabilities: v.telemetry_capabilities ?? [], detection_types: v.detection_types ?? [], prevention_types: v.prevention_types ?? [] })}
                          fields={[{ name: 'name', label: 'Control name', required: true, initial: c.name }, { name: 'category', label: 'Category', type: 'select', required: true, options: CONTROL_CATEGORIES, initial: c.category }, { name: 'vendor', label: 'Vendor', required: true, initial: c.vendor }, { name: 'product', label: 'Product', required: true, initial: c.product }, { name: 'product_version', label: 'Version', initial: c.product_version ?? '' }, { name: 'deployment_type', label: 'Deployment', type: 'select', required: true, options: [...DEPLOYMENTS, 'unknown'], initial: c.deployment_type ?? 'unknown' }, { name: 'telemetry_capabilities', label: 'Telemetry capabilities', type: 'list', initial: c.telemetry_capabilities.join(', ') }, { name: 'detection_types', label: 'Detection types', type: 'list', initial: c.detection_types.join(', ') }, { name: 'prevention_types', label: 'Prevention types', type: 'list', initial: c.prevention_types.join(', ') }]} />
                      </details>
                      <div className="mt-2">
                        <Action label={c.active ? 'Deactivate control' : 'Reactivate control'} disabled={!canWrite}
                          confirm={c.active ? `Deactivate ${c.name}? It disappears from the control list and pickers; its history is kept.` : `Reactivate ${c.name}?`}
                          run={() => purpleOps.patch(ws, `controls/${c.control_id}`, { row_version: c.row_version, active: !c.active })} />
                      </div>
                      <H>Asset coverage</H><Table rowKey="asset_id" rows={c.assets} empty="No asset mapped." cols={[['Asset', (a) => a.display_name], ['Type', (a) => a.asset_type]]} />
                      <Form submit="Update asset coverage" disabled={!canWrite} run={(v) => purpleOps.post(ws, `controls/${c.control_id}/assets`, v)} fields={[{ name: 'add', label: 'Asset ids to add', type: 'list' }, { name: 'remove', label: 'Asset ids to remove', type: 'list' }]} />
                      <H>Report a policy change in the product</H>
                      <Form submit="Record policy change" disabled={!canWrite} run={(v) => purpleOps.post(ws, `controls/${c.control_id}/policy-changed`, v)} fields={[{ name: 'note', label: 'What changed', required: true }]} />
                      <H>Health history</H><Table rowKey="observed_at" rows={c.health_history} empty="No health observation." cols={[['When', (h) => fmt(h.observed_at)], ['Status', (h) => <Status v={h.status} />], ['Source', (h) => h.source], ['Detail', (h) => h.detail]]} />
                    </>
                  )}
                </Loaded>
              </Panel>
              <Panel title="Effectiveness">
                <Loaded q={eff}>
                  {(e) => (
                    <>
                      <p className="text-sm">Detection {pct(e.detection)} · prevention {pct(e.prevention)} · telemetry {pct(e.telemetry)} · mean time to detect {secs(e.latency?.mean_time_to_detect)}</p>
                      <p className="text-sm">Composite: {e.composite?.score ?? e.composite?.reason}</p>
                      <Trend title="Success rate history" unit="%" series={['detection', 'prevention']} points={(e.history ?? []).map((h: Row) => ({ at: h.taken_at, values: [h.data.detection.rate, h.data.prevention.rate] }))} />
                      <H>History</H><Table rowKey="taken_at" rows={e.history} empty="No measurement recorded." cols={[['When', (h) => fmt(h.taken_at)], ['Method', (h) => h.methodology_version], ['Detection', (h) => pct(h.data.detection)], ['Prevention', (h) => pct(h.data.prevention)]]} />
                    </>
                  )}
                </Loaded>
              </Panel>
            </>
          )}
        </>
      }
    />
  );
}

export function TelemetryExplorer({ ws }: { ws: string }) {
  const [f, setF] = useState({ q: '', source_id: '', category: '', asset_id: '', host: '', since: '', until: '' });
  const [offset, setOffset] = useState(0);
  const [sel, setSel] = useState<string | null>(null);
  const [token, setToken] = useState<Row | null>(null);
  const [purged, setPurged] = useState<Row | null>(null);
  const toUnix = (s: string) => (s ? Math.floor(new Date(s).getTime() / 1000) : undefined);
  const events = useGet(ws, 'telemetry/events', { ...f, since: toUnix(f.since), until: toUnix(f.until), limit: 50, offset });
  const one = useGet(ws, sel ? `telemetry/events/${sel}` : null);
  const sources = useGet(ws, 'telemetry/sources');
  const dead = useGet(ws, 'telemetry/dead-letters');
  const controls = useGet(ws, 'controls');
  const opts = useOptions(ws);
  const campaigns = useQuery({ queryKey: ['px', ws, 'all-campaigns'], queryFn: () => campaignsApi.list(ws) });
  const { canWrite, canAdmin } = usePurple();
  const input = (k: keyof typeof f, label: string, type = 'text') => <input aria-label={label} placeholder={label} type={type} className={inputCls} value={f[k]} onChange={(e) => { setOffset(0); setF({ ...f, [k]: e.target.value }); }} />;
  return (
    <Split
      list={
        <>
          <Panel title="Events">
            <div className="mb-2 flex flex-wrap gap-2">
              {input('q', 'Search')}{input('host', 'Host')}
              <select aria-label="Asset filter" className={inputCls} value={f.asset_id} onChange={(e) => { setOffset(0); setF({ ...f, asset_id: e.target.value }); }}><option value="">All assets</option>{opts.assets.map(([v, l]: [string, string]) => <option key={v} value={v}>{l}</option>)}</select>
              <select aria-label="Source filter" className={inputCls} value={f.source_id} onChange={(e) => setF({ ...f, source_id: e.target.value })}><option value="">All sources</option>{(sources.data?.items ?? []).map((s: Row) => <option key={s.source_id} value={s.source_id}>{s.name}</option>)}</select>
              <select aria-label="Category filter" className={inputCls} value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}><option value="">All categories</option>{['authentication', 'identity', 'process', 'network', 'dns', 'firewall', 'endpoint_alert', 'ids_alert', 'cloud_audit', 'application', 'configuration', 'control_action', 'other'].map((c) => <option key={c}>{c}</option>)}</select>
              <label className="text-xs">From {input('since', 'From', 'datetime-local')}</label><label className="text-xs">To {input('until', 'To', 'datetime-local')}</label>
            </div>
            <Loaded q={events}>
              {(d) => (
                <>
                  <Table rowKey="event_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.event_id)} empty="No event matches." cols={[['Time', (r) => fmt(r.event_time)], ['Category', (r) => r.category], ['Type', (r) => r.event_type], ['Host', (r) => r.host ?? '-'], ['Outcome', (r) => r.outcome], ['Rule', (r) => r.rule_ref ?? '-']]} />
                  <div className="mt-2 flex items-center gap-2 text-xs"><button type="button" className="text-accent disabled:opacity-40" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 50))}>Previous</button><span>{d.total ? `${offset + 1}-${offset + d.items.length} of ${d.total}` : '0'}</span><button type="button" className="text-accent disabled:opacity-40" disabled={offset + 50 >= d.total} onClick={() => setOffset(offset + 50)}>Next</button></div>
                </>
              )}
            </Loaded>
          </Panel>
          <Panel title="Telemetry sources">
            <Table rowKey="source_id" rows={sources.data?.items} cols={[['Name', (s) => s.name], ['Format', (s) => s.format], ['Stored', (s) => s.accepted], ['Rejected', (s) => s.rejected], ['Last', (s) => fmt(s.last_event_at)], ['', (s) => <span className="flex gap-1">{s.push_enabled && <Action label="Rotate token" disabled={!canAdmin} run={() => purpleOps.post(ws, `telemetry/sources/${s.source_id}/rotate-token`)} onDone={setToken} />}<Action label={s.enabled ? 'Disable' : 'Enable'} disabled={!canAdmin} run={() => purpleOps.post(ws, `telemetry/sources/${s.source_id}/enabled`, { enabled: !s.enabled })} /></span>]]} />
            {token?.token && <div role="status" className="mt-2 rounded border border-amber-400/50 p-2 text-xs">Ingestion token for {token.name}, shown only now: <code className="break-all">{token.token}</code><br />{token.signing_secret && <>Signing secret, shown only now: <code className="break-all">{token.signing_secret}</code><br /></>}POST /api/v1/purple-ingest/{token.source_id} with header X-Ingest-Token.</div>}
            <Form submit="Create source" disabled={!canAdmin} why="Requires purple:admin." run={(v) => purpleOps.post(ws, 'telemetry/sources', v)} onDone={setToken}
              fields={[{ name: 'name', label: 'Source name', required: true }, { name: 'format', label: 'Record format', type: 'select', required: true, options: ['generic', 'ecs', 'suricata_eve', 'zeek', 'wazuh', 'syslog', 'otlp'] }, { name: 'control_id', label: 'Control', type: 'select', options: (controls.data?.items ?? []).map((c: Row) => [c.control_id, c.name] as [string, string]) }, { name: 'retention_days', label: 'Retention (days)', type: 'number' }, { name: 'redact_fields', label: 'Extra fields to redact', type: 'list' }, { name: 'require_signature', label: 'Require signed requests', type: 'checkbox' }]} />
            <H>Retention</H>
            <p className="text-xs text-text-secondary">Permanently deletes events and rejected records older than their source&apos;s retention, for every source in this workspace. Events cited by a validation correlation are kept.</p>
            <div className="mt-1">
              <Action label="Purge expired telemetry" disabled={!canAdmin} onDone={setPurged}
                confirm="Permanently delete expired telemetry in this workspace? This cannot be undone."
                run={() => { setPurged(null); return purpleOps.post(ws, 'telemetry/retention/purge'); }} />
              {!canAdmin && <p className="text-xs text-text-secondary">Requires purple:admin.</p>}
            </div>
            {purged && <p role="status" className="mt-1 text-sm">Deleted {purged.events_deleted} events and {purged.dead_letters_deleted} rejected records.</p>}
            <H>Import agent diagnostic results</H>
            <Form submit="Import agent results" disabled={!canWrite} run={(v) => purpleOps.post(ws, `telemetry/sources/${v.source_id}/import-agent-results`, { campaign_id: v.campaign_id, since: v.since ?? 0 })} fields={[{ name: 'source_id', label: 'Generic source', type: 'select', required: true, options: (sources.data?.items ?? []).filter((s: Row) => s.format === 'generic').map((s: Row) => [s.source_id, s.name] as [string, string]) }, { name: 'campaign_id', label: 'Agent campaign', type: 'select', required: true, options: (campaigns.data?.items ?? []).map((c) => [c.campaign_id, c.name] as [string, string]) }, { name: 'since', label: 'Results since', type: 'datetime' }]} />
            <H>Import recorded telemetry</H>
            <Form submit="Import" disabled={!canWrite} run={(v) => purpleOps.post(ws, `telemetry/sources/${v.source_id}/import`, { records: v.records })} fields={[{ name: 'source_id', label: 'Into source', type: 'select', required: true, options: (sources.data?.items ?? []).map((s: Row) => [s.source_id, s.name] as [string, string]) }, { name: 'records', label: 'Records (JSON array)', type: 'json', required: true }]} />
          </Panel>
          <Panel title="Rejected records (dead letters)">
            <Table rowKey="dl_id" rows={dead.data?.items} empty="No open rejected record." cols={[['Received', (r) => fmt(r.received_at)], ['Reason', (r) => r.reason], ['Attempts', (r) => r.attempts], ['', (r) => <span className="flex gap-1"><Action label="Retry" disabled={!canWrite} run={() => purpleOps.post(ws, `telemetry/dead-letters/${r.dl_id}/retry`)} /><Action label="Discard" disabled={!canWrite} run={() => purpleOps.post(ws, `telemetry/dead-letters/${r.dl_id}/discard`)} /></span>]]} />
          </Panel>
        </>
      }
      detail={!sel ? <GlassCard><Empty>Select an event.</Empty></GlassCard> : (
        <Panel title="Event">
          <Loaded q={one}>
            {(e) => (
              <>
                <H>Original source reference</H><Code value={e.source_reference} />
                <H>Normalized event</H><Code value={Object.fromEntries(Object.entries(e).filter(([k]) => !['original', 'source_reference', 'related', 'related_rules'].includes(k)))} />
                <H>Original record (secrets redacted)</H><Code value={e.original} />
                <H>Related detection rules</H><Table rowKey="rule_id" rows={e.related_rules} empty="No deployed rule uses this identifier." cols={[['Rule', (r) => r.name]]} />
                <H>Related validations</H><Table rowKey="validation_id" rows={e.related} empty="Not correlated with any validation." cols={[['Validation', (r) => r.validation_id], ['Expected', (r) => r.expected_id], ['Confidence', (r) => <Status v={r.confidence} />], ['Review', (r) => r.review_status]]} />
              </>
            )}
          </Loaded>
        </Panel>
      )}
    />
  );
}
