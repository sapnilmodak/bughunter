'use client';

/** Command center, ATT&CK navigator, threat profiles and campaign studio. */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { Panel, StatTile } from '@/components/console';
import { campaignsApi } from '@/lib/api/campaigns';
import { Row, download, purpleOps } from '@/lib/api/purple-ops';
import { Action, Code, Empty, Form, H, Loaded, Split, Status, Table, Trend, fmt, inputCls, pct, secs, useGet, useOptions, usePurple } from './kit';

export type Go = (tab: string, filter?: Row) => void;

export function CommandCenter({ ws, go }: { ws: string; go: Go }) {
  const q = useGet(ws, 'overview');
  return (
    <Loaded q={q}>
      {(o) => {
        const tiles: [string, string | number, string, string, Row?][] = [
          ['Active campaigns', o.active_campaigns, 'campaigns', 'with a purple team profile'],
          ['Validated controls', `${o.validated_controls} / ${o.registered_controls}`, 'controls', 'validated at least once / registered'],
          ['Detection success', pct(o.detection), 'analytics', `${o.detection.inconclusive} inconclusive`],
          ['Prevention success', pct(o.prevention), 'analytics', `${o.prevention.inconclusive} inconclusive`],
          ['ATT&CK validated', o.attack_coverage.unavailable ? 'unavailable' : `${o.attack_coverage.validated} / ${o.attack_coverage.total}`, 'navigator', o.attack_coverage.unavailable ?? `dataset ${o.attack_coverage.dataset_version}`],
          ['Open gaps', o.open_gaps, 'gaps', `${o.candidate_gaps} candidates to confirm`],
          ['Mean time to detect', secs(o.latency.mean_time_to_detect), 'analytics', `${o.latency.mean_time_to_detect.samples} samples`],
          ['Mean time to respond', secs(o.latency.mean_time_to_respond), 'analytics', `${o.latency.mean_time_to_respond.samples} samples`],
          ['Connector health', Object.entries(o.connector_health as Row).map(([k, n]) => `${n} ${k}`).join(', ') || 'no connectors', 'controls', 'last real check'],
          ['Pending retests', o.pending_retests, 'gaps', 'ready or running', { status: 'ready_for_retest' }],
          ['Completed validations', o.completed_validations, 'validations', `${o.running_validations} running`],
          ['Telemetry events', o.telemetry_events, 'telemetry', 'stored'],
        ];
        return (
          <>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {tiles.map(([label, value, tab, hint, filter]) => <StatTile key={label} label={label} value={value} hint={hint} onClick={() => go(tab, filter)} />)}
            </div>
            <p className="mt-3 text-xs text-text-secondary">{o.note}. Select a figure to see the records behind it.</p>
          </>
        );
      }}
    </Loaded>
  );
}

const SHORT: Record<string, string> = { NOT_ASSESSED: '-', NO_TELEMETRY: 'NT', NO_DETECTION_RULE: 'NR', RULE_AVAILABLE_UNTESTED: 'RU', DETECTION_VALIDATED: 'DV', PREVENTION_VALIDATED: 'PV', PARTIALLY_VALIDATED: 'PA', VALIDATION_FAILED: 'VF', STALE_VALIDATION: 'ST', INCONCLUSIVE: 'IN' };
const CELL: Record<string, string> = { DETECTION_VALIDATED: 'border-emerald-400/60 bg-emerald-500/15', PREVENTION_VALIDATED: 'border-teal-400/60 bg-teal-500/15', VALIDATION_FAILED: 'border-red-400/60 bg-red-500/15', PARTIALLY_VALIDATED: 'border-amber-400/60 bg-amber-500/15', STALE_VALIDATION: 'border-orange-400/60 bg-orange-500/10', INCONCLUSIVE: 'border-violet-400/60 bg-violet-500/10', RULE_AVAILABLE_UNTESTED: 'border-sky-400/60 bg-sky-500/10', NO_DETECTION_RULE: 'border-orange-300/40', NO_TELEMETRY: 'border-slate-400/50' };

export function Navigator({ ws }: { ws: string }) {
  const [f, setF] = useState({ domain: 'enterprise-attack', control_id: '', threat_profile_id: '', status: '', evidence: '' });
  const [search, setSearch] = useState('');
  const [sel, setSel] = useState<string | null>(null);
  const q = useGet(ws, 'coverage/matrix', f);
  const controls = useGet(ws, 'controls');
  const profiles = useGet(ws, 'threat-profiles');
  const trends = useGet(ws, 'coverage/trends', { domain: f.domain });
  const detail = useGet(ws, sel ? `coverage/techniques/${sel}` : null);
  const { canWrite, canAdmin } = usePurple();
  const [cmp, setCmp] = useState({ a: '', b: '' });
  const snaps: Row[] = trends.data?.items ?? [];
  const snap = (id: string) => snaps.find((s) => s.snapshot_id === id);
  const changed = () => {
    const a = snap(cmp.a)?.data.statuses ?? {}, b = snap(cmp.b)?.data.statuses ?? {};
    return Array.from(new Set([...Object.keys(a), ...Object.keys(b)])).filter((t) => a[t] !== b[t]).sort().map((t) => ({ technique_id: t, before: a[t] ?? 'NOT_ASSESSED', after: b[t] ?? 'NOT_ASSESSED' }));
  };
  const pick = (k: keyof typeof f, label: string, options: [string, string][]) => (
    <select aria-label={label} className={inputCls} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })}>
      {k !== 'domain' && <option value="">{label}: all</option>}
      {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        {pick('domain', 'Domain', [['enterprise-attack', 'Enterprise'], ['mobile-attack', 'Mobile'], ['ics-attack', 'ICS']])}
        {pick('control_id', 'Control', (controls.data?.items ?? []).map((c: Row) => [c.control_id, c.name]))}
        {pick('threat_profile_id', 'Threat profile', (profiles.data?.items ?? []).map((c: Row) => [c.profile_id, c.name]))}
        {pick('status', 'Status', Object.keys(SHORT).map((s) => [s, s.replace(/_/g, ' ')]))}
        {pick('evidence', 'Evidence', [['with', 'with evidence'], ['without', 'without evidence']])}
        <input aria-label="Search techniques" placeholder="Search id or name" className={inputCls} value={search} onChange={(e) => setSearch(e.target.value)} />
        <Action label="Export Navigator layer" run={async () => download(JSON.stringify(await purpleOps.get(ws, 'coverage/navigator-layer', { domain: f.domain }), null, 2), `coverage-${f.domain}.json`)} />
        <Action label="Take snapshot" disabled={!canWrite} run={() => purpleOps.post(ws, 'coverage/snapshots', {}, { domain: f.domain })} />
        <Action label="Synchronize ATT&CK" disabled={!canAdmin} run={() => purpleOps.attackSync(f.domain)} />
      </div>
      <Loaded q={q}>
        {(m) => {
          const needle = search.trim().toLowerCase();
          const cells: Row[] = m.techniques.filter((t: Row) => !needle || `${t.technique_id} ${t.name}`.toLowerCase().includes(needle));
          return (
            <>
              <p className="text-xs text-text-secondary">ATT&amp;CK {m.dataset_version} · {m.summary.validated} of {m.total} validated · {m.summary.definition}</p>
              <ul className="flex flex-wrap gap-2 text-xs" aria-label="Legend">{Object.entries(SHORT).map(([k, s]) => <li key={k} className={`rounded border px-2 py-0.5 ${CELL[k] ?? 'border-veil/15'}`}><b>{s}</b> {k.replace(/_/g, ' ').toLowerCase()} ({m.counts[k]})</li>)}</ul>
              <div className="flex gap-2 overflow-x-auto pb-2" role="group" aria-label="ATT&CK matrix">
                {m.tactics.filter((tac: Row) => !needle || cells.some((c) => c.tactics.includes(tac.shortname))).map((tac: Row) => {
                  const mine = cells.filter((c) => c.tactics.includes(tac.shortname));
                  return (
                    <section key={tac.stix_id} className="w-44 flex-none" aria-label={tac.name}>
                      <h3 className="mb-1 text-xs font-semibold">{tac.name} <span className="text-text-secondary">({mine.length})</span></h3>
                      <div className="max-h-[32rem] space-y-1 overflow-y-auto">
                        {mine.map((c) => (
                          <button key={c.technique_id} type="button" onClick={() => setSel(c.technique_id)} aria-pressed={sel === c.technique_id} aria-label={`${c.technique_id} ${c.name}: ${c.status.replace(/_/g, ' ')}`}
                            className={`block w-full rounded border px-1.5 py-1 text-left text-[11px] ${CELL[c.status] ?? 'border-veil/15'} ${c.is_subtechnique ? 'ml-2 w-[calc(100%-0.5rem)]' : ''}`}>
                            <span className="font-mono">{c.technique_id}</span> <b className="float-right">{SHORT[c.status]}</b><span className="block truncate">{c.name}</span>
                          </button>
                        ))}
                      </div>
                    </section>
                  );
                })}
              </div>
            </>
          );
        }}
      </Loaded>
      {sel && (
        <Panel title={`Evidence for ${sel}`}>
          <Loaded q={detail}>
            {(d) => (
              <>
                <Status v={d.status} />
                <H>Dimensions</H><Code value={d.dimensions} />
                <H>Rules</H><Table rowKey="rule_id" rows={d.rules} cols={[['Rule', (r) => r.name], ['State', (r) => <Status v={r.lifecycle} />]]} />
                <H>Validations</H><Table rowKey="validation_id" rows={d.validations} cols={[['Scenario', (r) => `${r.scenario_key} v${r.scenario_version}`], ['Ended', (r) => fmt(r.ended_at)], ['Detection', (r) => <Status v={r.detection_status} />], ['Prevention', (r) => <Status v={r.prevention_status} />], ['Evidence', (r) => r.evidence_artifact_id ?? 'none']]} />
              </>
            )}
          </Loaded>
        </Panel>
      )}
      <Panel title="History">
        <Trend title="Techniques by state" series={['validated', 'failed', 'stale']} points={snaps.map((s) => ({ at: s.taken_at, values: [s.data.summary.validated, s.data.counts.VALIDATION_FAILED, s.data.counts.STALE_VALIDATION] }))} />
        {snaps.length > 1 && (
          <>
            <div className="my-2 flex flex-wrap gap-2">{(['a', 'b'] as const).map((k) => <select key={k} aria-label={k === 'a' ? 'Compare snapshot' : 'With snapshot'} className={inputCls} value={cmp[k]} onChange={(e) => setCmp({ ...cmp, [k]: e.target.value })}><option value="">{k === 'a' ? 'Compare snapshot' : 'With snapshot'}</option>{snaps.map((s) => <option key={s.snapshot_id} value={s.snapshot_id}>{fmt(s.taken_at)} (ATT&amp;CK {s.dataset_version})</option>)}</select>)}</div>
            {cmp.a && cmp.b && <Table rowKey="technique_id" rows={changed()} empty="No technique changed state between these snapshots." cols={[['Technique', (r) => r.technique_id], ['Before', (r) => <Status v={r.before} />], ['After', (r) => <Status v={r.after} />]]} />}
          </>
        )}
        <Table rowKey="snapshot_id" rows={trends.data?.items} empty="No snapshot taken yet." cols={[['Taken', (r) => fmt(r.taken_at)], ['Dataset', (r) => r.dataset_version], ['Validated', (r) => `${r.data.summary.validated} / ${r.data.total}`], ['Failed', (r) => r.data.counts.VALIDATION_FAILED], ['Stale', (r) => r.data.counts.STALE_VALIDATION]]} />
      </Panel>
    </div>
  );
}

export function ThreatProfiles({ ws }: { ws: string }) {
  const [sel, setSel] = useState<string | null>(null);
  const list = useGet(ws, 'threat-profiles');
  const one = useGet(ws, sel ? `threat-profiles/${sel}` : null);
  const assessment = useGet(ws, sel ? `threat-profiles/${sel}/assessment` : null);
  const scenarios = useGet(ws, 'validation-scenarios', { status: 'approved', limit: 500 });
  const { canWrite } = usePurple();
  const opts = useOptions(ws);
  const mapped = useGet(ws, 'mappings', { subject_kind: 'asset', limit: 500 });
  return (
    <Split
      list={
        <>
          <Panel title="Threat profiles"><Loaded q={list}>{(d) => <Table rowKey="profile_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.profile_id)} cols={[['Name', (r) => r.name], ['Domain', (r) => r.domain], ['Industry', (r) => r.industry ?? '-']]} />}</Loaded></Panel>
          <Panel title="New profile (documented intelligence only)">
            <Form submit="Create profile" disabled={!canWrite} why="Requires purple:write." run={(v) => purpleOps.post(ws, 'threat-profiles', v)} onDone={(r) => setSel(r.profile_id)}
              fields={[{ name: 'name', label: 'Name', required: true }, { name: 'industry', label: 'Industry' }, { name: 'group_ids', label: 'ATT&CK group ids (G0000)', type: 'list' }, { name: 'campaign_ids', label: 'ATT&CK campaign ids (C0000)', type: 'list' }, { name: 'technology_categories', label: 'Technology categories', type: 'list' }, { name: 'references', label: 'Intelligence references (URLs)', type: 'list' }]} />
          </Panel>
        </>
      }
      detail={!sel ? <GlassCard><Empty>Select a profile to see its assessment.</Empty></GlassCard> : (
        <>
          <Panel title="Profile"><Loaded q={one}>{(d) => <Code value={d} />}</Loaded></Panel>
          <Panel title="Defensive assessment">
            <Loaded q={assessment}>
              {(a) => {
                const ids = new Set<string>((a.techniques ?? []).map((t: Row) => t.technique_id));
                const matching = (scenarios.data?.items ?? []).filter((s: Row) => s.definition.attack_techniques.some((t: string) => ids.has(t)));
                return (
                  <>
                    <p className="text-sm">{a.technique_total} documented techniques</p>
                    <Table rowKey="technique_id" rows={a.techniques} cols={[['Technique', (r) => `${r.technique_id} ${r.name ?? ''}`], ['Details', (r) => <code className="text-xs">{JSON.stringify(r).slice(0, 240)}</code>]]} />
                    <H>Assets mapped to these techniques</H>
                    <Table rowKey="mapping_id" rows={(mapped.data?.items ?? []).filter((m: Row) => ids.has(m.technique_id))} empty="No asset is mapped to these techniques." cols={[['Asset', (m) => opts.assets.find(([id]: [string, string]) => id === m.subject_id)?.[1] ?? m.subject_id], ['Technique', (m) => m.technique_id], ['Mapping', (m) => <Status v={m.status} />]]} />
                    <H>Approved scenarios that cover these techniques</H>
                    <Table rowKey="scenario_id" rows={matching} empty="No approved scenario covers these techniques." cols={[['Scenario', (r) => `${r.name} v${r.version}`], ['Techniques', (r) => r.definition.attack_techniques.join(', ')]]} />
                  </>
                );
              }}
            </Loaded>
          </Panel>
        </>
      )}
    />
  );
}

export function CampaignStudio({ ws, go }: { ws: string; go: Go }) {
  const [sel, setSel] = useState<string | null>(null);
  const list = useGet(ws, 'campaigns');
  const all = useQuery({ queryKey: ['px', ws, 'all-campaigns'], queryFn: () => campaignsApi.list(ws) });
  const one = useGet(ws, sel ? `campaigns/${sel}` : null);
  const opts = useOptions(ws);
  const { canWrite } = usePurple();
  return (
    <Split
      list={
        <>
          <Panel title="Purple team campaigns"><Loaded q={list}>{(d) => <Table rowKey="campaign_id" rows={d.items} selected={sel} onSelect={(r) => setSel(r.campaign_id)} empty="No campaign has a purple team profile yet." cols={[['Name', (r) => r.name], ['Type', (r) => r.campaign_type.replace(/_/g, ' ')], ['Status', (r) => <Status v={r.status} />]]} />}</Loaded></Panel>
          <Panel title="Configure a campaign">
            <p className="text-xs text-text-secondary">Scope, rules of engagement, operators, approvals and emergency suspension are managed in <a className="text-accent" href="/campaigns">Campaign Governance</a>.</p>
            <Form submit="Save purple team profile" disabled={!canWrite} why="Requires purple:write and campaign lead."
              run={(v) => purpleOps.post(ws, 'campaigns', { campaign_id: v.campaign_id, campaign_type: v.campaign_type, config: { objective: v.objective ?? '', control_ids: v.control_ids ?? [], scenario_ids: v.scenario_ids ?? [], technique_ids: v.technique_ids ?? [], asset_ids: v.asset_ids ?? [], reporting_requirements: v.reporting ?? [] } })}
              onDone={(r) => setSel(r.campaign.campaign_id)}
              fields={[
                { name: 'campaign_id', label: 'Campaign', type: 'select', required: true, options: (all.data?.items ?? []).map((c) => [c.campaign_id, `${c.name} (${c.status})`] as [string, string]) },
                { name: 'campaign_type', label: 'Type', type: 'select', required: true, options: ['detection_validation', 'prevention_validation', 'telemetry_coverage', 'threat_informed', 'control_assessment', 'rule_regression', 'remediation_verification', 'continuous_validation'] },
                { name: 'objective', label: 'Objective', type: 'textarea', rows: 2 },
                { name: 'control_ids', label: 'Security controls', type: 'multi', options: opts.controls },
                { name: 'scenario_ids', label: 'Validation scenarios', type: 'multi', options: opts.scenarios }, { name: 'technique_ids', label: 'Technique ids', type: 'list' }, { name: 'asset_ids', label: 'Asset scope', type: 'multi', options: opts.assets }, { name: 'reporting', label: 'Reporting requirements', type: 'list' },
              ]} />
          </Panel>
        </>
      }
      detail={!sel ? <GlassCard><Empty>Select a campaign.</Empty></GlassCard> : (
        <Panel title="Campaign">
          <Loaded q={one}>
            {(d) => (
              <>
                <p className="text-sm">{d.campaign.name} <Status v={d.campaign.status} /></p>
                <H>Purple team configuration</H><Code value={d.purple_profile} />
                <H>Scope</H><Code value={d.campaign.scope} />
                <H>Validations and results</H>
                <Table rowKey="validation_id" rows={d.validations} onSelect={(r) => go('validations', { validation_id: r.validation_id })} cols={[['Created', (r) => fmt(r.created_at)], ['Execution', (r) => <Status v={r.execution_status} />], ['Telemetry', (r) => <Status v={r.telemetry_status} />], ['Detection', (r) => <Status v={r.detection_status} />], ['Prevention', (r) => <Status v={r.prevention_status} />]]} />
              </>
            )}
          </Loaded>
        </Panel>
      )}
    />
  );
}
