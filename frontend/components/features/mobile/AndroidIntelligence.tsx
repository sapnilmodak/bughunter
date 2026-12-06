'use client';

import { useMemo, useState } from 'react';
import type { MobileComponent, MobileResults } from '@/lib/api/mobile';
import {
  Block,
  Card,
  ChipGroup,
  type Col,
  ExpandTable,
  MiniTable,
  Notice,
  Tag,
} from '@/components/features/scanner/ScannerKit';

/**
 * Android evidence views: component exposure, permissions, stage telemetry,
 * rule outcomes and the risk breakdown. Everything shown comes from the scan
 * result; scans made before these fields existed render nothing here.
 */

type Tone = 'red' | 'amber' | 'green' | 'accent' | undefined;

const STAGE_TONE: Record<string, Tone> = { passed: 'green', partial: 'amber', failed: 'red', timeout: 'red' };
const RULE_TONE: Record<string, Tone> = { passed: 'green', findings: 'accent', inconclusive: 'amber', error: 'red' };
const EXPOSURE_TONE: Record<string, Tone> = { exposed: 'red', undetermined: 'amber', protected: 'green' };
const words = (value: string) => value.replace(/_/g, ' ');
const shortName = (name: string) => name.slice(name.lastIndexOf('.') + 1);

export function ScanStages({ stages }: { stages: NonNullable<MobileResults['stages']> }) {
  return (
    <Card title="Analysis pipeline" sub="What each stage actually did. Skipped and unsupported stages are not clean results.">
      <MiniTable
        headers={['Stage', 'State', 'Time', 'Detail']}
        rows={stages.map((s) => [
          <span key="n" className="tz-mono">{words(s.name)}</span>,
          <Tag key="s" tone={STAGE_TONE[s.status]}>{s.status}</Tag>,
          s.duration_ms ? `${s.duration_ms.toFixed(0)} ms` : '-',
          <span key="d" className="tz-muted">{s.error || s.detail || '-'}</span>,
        ])}
      />
    </Card>
  );
}

type ExposureFilter = 'all' | 'exposed' | 'protected' | 'undetermined' | 'not_exported' | 'disabled';

function guardText(c: MobileComponent) {
  const one = (g: MobileComponent['guard']) => (g.permission ? `${shortName(g.permission)} (${g.strength})` : 'none');
  if (c.type === 'provider' && c.read_guard && c.write_guard) {
    return `read: ${one(c.read_guard)} / write: ${one(c.write_guard)}`;
  }
  return one(c.guard);
}

function Components({ components }: { components: MobileComponent[] }) {
  const [filter, setFilter] = useState<ExposureFilter>('all');
  const counts = useMemo(() => {
    const out: Record<string, number> = {};
    components.forEach((c) => (out[c.exposure] = (out[c.exposure] || 0) + 1));
    return out;
  }, [components]);
  const rows = filter === 'all' ? components : components.filter((c) => c.exposure === filter);
  const columns: Col<MobileComponent>[] = [
    { key: 'name', header: 'Component', cell: (c) => <span className="tz-mono" title={c.name}>{shortName(c.name)}</span> },
    { key: 'type', header: 'Type', cell: (c) => <Tag>{c.type}</Tag> },
    {
      key: 'declared',
      header: 'android:exported',
      cell: (c) => <span className="tz-mono">{c.declared_exported === null ? 'not set' : String(c.declared_exported)}</span>,
    },
    { key: 'exp', header: 'Effective', cell: (c) => <Tag tone={EXPOSURE_TONE[c.exposure]}>{words(c.exposure)}</Tag> },
    { key: 'guard', header: 'Permission guard', cell: (c) => <span className="tz-mono tz-muted">{guardText(c)}</span> },
  ];
  return (
    <Card title="Attack surface" sub={`${components.length} manifest component(s)`} bodyClass="">
      <div style={{ padding: 12 }}>
        <ChipGroup<ExposureFilter>
          label="Exposure filter"
          value={filter}
          onChange={setFilter}
          options={(['all', 'exposed', 'protected', 'undetermined', 'disabled', 'not_exported'] as const).map((id) => ({
            id,
            label: words(id),
            n: id === 'all' ? components.length : counts[id] || 0,
          }))}
        />
      </div>
      <ExpandTable
        label="Manifest components"
        rows={rows}
        columns={columns}
        maxHeight={520}
        empty="No components match this filter."
        rowKey={(c, i) => `${c.name}-${i}`}
        renderDetail={(c) => (
          <>
            <Block label="Full name"><span className="sk-file">{c.name}</span></Block>
            <Block label={`AndroidManifest.xml line ${c.line}`}><p>{c.export_reason}</p></Block>
            <Block label="Protection"><p>{c.protection.detail}</p></Block>
            {c.target_activity && <Block label="Alias target"><span className="sk-file">{c.target_activity}</span></Block>}
            {c.authorities.length > 0 && (
              <Block label="Authorities"><p>{c.authorities.join(', ')}{c.grant_uri_permissions ? ' (URI grants enabled)' : ''}</p></Block>
            )}
            {c.intent_filters.map((f, i) => (
              <Block key={i} label={`Intent filter (line ${f.line})`}>
                <p className="tz-mono">
                  {[...f.actions, ...f.categories, ...f.data.map((d) => Object.entries(d).map(([k, v]) => `${k}=${v}`).join(' '))].join(' | ')}
                </p>
              </Block>
            ))}
            {c.issues.length > 0 && <Block label="Notes"><p>{c.issues.join(' ')}</p></Block>}
          </>
        )}
      />
    </Card>
  );
}

function Permissions({ results }: { results: MobileResults }) {
  const rows = results.permission_details || [];
  const s = results.permission_summary || {};
  return (
    <Card
      title="Permissions"
      sub={`${s.declared ?? rows.length} declared - ${s.dangerous ?? 0} dangerous, ${s.special_access ?? 0} special access, ${s.unknown ?? 0} not in the platform database`}
    >
      <MiniTable
        headers={['Permission', 'Protection level', 'How it is granted', 'Notes']}
        rows={rows.map((p) => [
          <span key="n" className="tz-mono" title={p.name}>{p.name}</span>,
          <Tag key="l" tone={p.protection_level === 'dangerous' || p.special_access ? 'amber' : undefined}>
            {p.protection_level}{p.special_access ? ' + special access' : ''}
          </Tag>,
          words(p.grant),
          <span key="t" className="tz-muted">{p.notes.join(' ') || '-'}</span>,
        ])}
      />
    </Card>
  );
}

function RuleResults({ rules }: { rules: NonNullable<MobileResults['rules']> }) {
  return (
    <Card title="Rule execution" sub="Every check and its outcome, including skipped and inconclusive ones.">
      <MiniTable
        headers={['Check', 'Outcome', 'Findings', 'Reason']}
        rows={rules.map((r) => [
          r.title,
          <Tag key="s" tone={RULE_TONE[r.status]}>{r.status}</Tag>,
          r.matched,
          <span key="d" className="tz-muted">{r.reason || '-'}</span>,
        ])}
      />
    </Card>
  );
}

function RiskBreakdown({ risk }: { risk: NonNullable<MobileResults['risk']> }) {
  return (
    <Card title="Why this score" sub={`${risk.score}/100, higher is safer. Total deduction ${risk.total_penalty}.`}>
      {risk.provisional && (
        <Notice>Provisional: these stages were incomplete or unsupported: {risk.incomplete_stages.map(words).join(', ')}.</Notice>
      )}
      <p className="tz-lead" style={{ fontSize: 13, margin: '8px 0' }}>{risk.formula}</p>
      <MiniTable
        headers={['Rule', 'Findings', 'Points deducted']}
        rows={risk.breakdown.filter((r) => r.penalty > 0).map((r) => [
          <span key="r" className="tz-mono">{r.rule_id}</span>,
          r.findings,
          r.penalty,
        ])}
      />
    </Card>
  );
}

export function AndroidIntelligence({ results }: { results: MobileResults }) {
  if (!results.stages) return null;
  return (
    <>
      {results.scan_status === 'partial' && (
        <Notice>Partial analysis: some stages or manifest values could not be completed. See the pipeline below.</Notice>
      )}
      <ScanStages stages={results.stages} />
      {results.components && <Components components={results.components} />}
      {results.permission_details && <Permissions results={results} />}
      {results.risk && <RiskBreakdown risk={results.risk} />}
      {results.rules && <RuleResults rules={results.rules} />}
    </>
  );
}
