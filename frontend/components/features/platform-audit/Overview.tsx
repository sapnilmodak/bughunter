'use client';

import { useQuery } from '@tanstack/react-query';
import { Activity, AlertTriangle, Boxes, Database, FlaskConical, GitBranch, Layers, ShieldAlert, ShieldCheck } from 'lucide-react';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { FlowDiagram, Panel, RadialWheel, StatTile, type FlowNode, type WheelSegment } from '@/components/console';
import { platformAuditApi } from '@/lib/api/platform-audit';
import { Empty, ErrorBox } from './shared';

export type TabId =
  | 'overview' | 'architecture' | 'frontend' | 'backend' | 'apis' | 'database' | 'engines' | 'attack-graph'
  | 'purple-team' | 'security' | 'debt' | 'tests' | 'evidence' | 'runs' | 'reports' | 'config' | 'repositories' | 'activity';

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_COLOR: Record<string, string> = { critical: '#F65466', high: '#FB923C', medium: '#F7B540', low: '#34D399', info: '#60A5FA' };
const STATUS_COLOR: Record<string, string> = {
  IMPLEMENTED_UNVERIFIED: 'var(--amber)', IMPLEMENTED_AND_VERIFIED: 'var(--green)', UI_ONLY: 'var(--blue)', BROKEN: 'var(--red)', PARTIALLY_IMPLEMENTED: 'var(--violet)',
};

/** Every figure is read from the audit database through /summary. Each node, wheel and tile drills down to its detail view. */
export function Overview({ go }: { go: (t: TabId) => void }) {
  const { data: s, isLoading, error, refetch } = useQuery({ queryKey: ['pa', 'summary'], queryFn: () => platformAuditApi.summary(), refetchInterval: 15000 });
  if (isLoading) return <LoadingSpinner />;
  if (error) return <ErrorBox error={error} onRetry={() => refetch()} />;
  if (!s?.run_id) return <GlassCard><Empty>No completed audit yet. Open <button type="button" className="text-accent underline" onClick={() => go('runs')}>Audit Runs</button>, choose what to audit (this platform, a git repository, a ZIP of your project, or a server folder) and press Start audit. Every number on this page comes from a run.</Empty></GlassCard>;

  const generic = s.profile === 'generic';
  const total = (o?: Record<string, number>) => Object.values(o ?? {}).reduce((a, b) => a + b, 0);
  const langs = Object.entries(s.languages ?? {});
  const openFindings = total(s.open_findings_by_severity);
  const openDebt = total(s.open_technical_debt_by_severity);

  // Left: what the audit inventoried. Hub: the evidence behind it. Right: what it found.
  const left: (FlowNode & { tab: TabId })[] = [
    { id: 'frontend', label: 'Frontend modules', value: s.frontend_modules ?? 0, color: 'var(--accent)', tab: 'frontend' },
    { id: 'apis', label: 'API endpoints', value: s.api_endpoints ?? 0, color: 'var(--blue)', tab: 'apis' },
    { id: 'tables', label: 'Database tables', value: s.database_tables ?? 0, color: 'var(--violet)', tab: 'database' },
    { id: 'deps', label: 'Dependencies', value: s.dependencies ?? 0, color: 'var(--green)', tab: 'backend' },
    { id: 'tests', label: 'Test files', value: s.test_files ?? 0, color: 'var(--amber)', tab: 'tests' },
    { id: 'mods', label: generic ? 'Code modules' : 'Security engines', value: s.engines ?? 0, color: 'var(--gold)', tab: 'engines' },
  ];
  const right: FlowNode[] = SEV_ORDER.filter((k) => s.open_findings_by_severity?.[k]).map((k) => ({ id: k, label: `${k} open`, value: s.open_findings_by_severity![k], color: SEV_COLOR[k] }));
  const authed = Math.max(0, (s.api_endpoints ?? 0) - (s.unauthenticated_api_endpoints ?? 0));
  const authWheel: WheelSegment[] = [
    { id: 'auth', label: generic ? 'Recognised auth' : 'Auth in code', value: authed, color: 'var(--green)' },
    { id: 'noauth', label: generic ? 'No recognised auth' : 'No in-code auth', value: s.unauthenticated_api_endpoints ?? 0, color: 'var(--red)' },
  ];
  const feWheel: WheelSegment[] = Object.entries(s.frontend_status_breakdown ?? {}).map(([k, v]) => ({ id: k, label: k.replace(/_/g, ' ').toLowerCase(), value: v, color: STATUS_COLOR[k] ?? 'var(--muted)' }));
  const debtWheel: WheelSegment[] = SEV_ORDER.filter((k) => s.open_technical_debt_by_severity?.[k]).map((k) => ({ id: k, label: k, value: s.open_technical_debt_by_severity![k], color: SEV_COLOR[k] }));

  return (
    <div className="console-stack">
      {(s.stale_reviews ?? 0) > 0 && (
        <div role="alert" className="rounded-lg border border-red-400/35 bg-red-500/10 p-3 text-sm text-red-300">
          {s.stale_reviews} reviewed finding(s) cite code that has changed since review. <button type="button" className="underline" onClick={() => go('security')}>Open Security Audit</button>
        </div>
      )}

      <Panel
        tone="accent" icon={Activity} title={`${s.target?.name ?? 'Audited project'} architecture flow`}
        subtitle={`${generic ? 'Generic discovery (layout-agnostic)' : 'This platform: deep discovery'}${s.target?.branch ? `, branch ${s.target.branch}` : ''}${langs.length ? `. Languages: ${langs.slice(0, 5).map(([k, n]) => `${k} ${n}`).join(', ')}` : ''}`}
        aside={<span>{openFindings} open findings</span>}
      >
        <FlowDiagram
          left={left} right={right.length ? right : [{ id: 'clean', label: 'no open findings', value: 0, color: 'var(--green)' }]}
          coreLabel="Evidence records" coreValue={s.evidence_records ?? 0} coreSub={`${s.relationships ?? 0} relationships`}
          leftTitle="Inventoried" rightTitle="Open security findings" height={400}
          onNodeClick={(side, node) => go(side === 'left' ? ((left.find((l) => l.id === node?.id)?.tab) ?? 'overview') : side === 'right' ? 'security' : 'evidence')}
        />
        {s.target?.url && <p className="mt-2 break-all text-xs text-text-secondary">{s.target.url}</p>}
        {generic && <p className="mt-2 text-[11px] text-text-secondary">Routes, schemas and dependencies of foreign projects are found by recognising common frameworks (FastAPI, Flask, Express, NestJS, Next.js, SQL, Alembic, SQLAlchemy, Prisma). Authentication is recognised by common names, so those findings are INFERRED. Secrets and vulnerability scanning belong to the scanner engines; this audit maps and checks structure.</p>}
      </Panel>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <Panel title="API authentication coverage" icon={ShieldCheck} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('apis')}>API Explorer</button>}>
          <RadialWheel segments={authWheel} centerValue={s.api_endpoints ?? 0} centerLabel="endpoints" height={300} onSegmentClick={() => go('apis')} emptyLabel="No endpoints discovered." />
        </Panel>
        <Panel title={generic ? 'Frontend routes' : 'Frontend module status'} icon={Layers} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('frontend')}>Inventory</button>}>
          <RadialWheel segments={feWheel} centerValue={s.frontend_modules ?? 0} centerLabel="modules" height={300} onSegmentClick={() => go('frontend')} emptyLabel="No frontend modules found." />
        </Panel>
        <Panel title="Open technical debt" icon={AlertTriangle} aside={<button type="button" className="text-accent hover:underline" onClick={() => go('debt')}>Technical debt</button>}>
          <RadialWheel segments={debtWheel} centerValue={openDebt} centerLabel="open items" centerSub={`${s.critical_technical_debt ?? 0} critical/high`} height={300} onSegmentClick={() => go('debt')} emptyLabel="No open technical debt." />
        </Panel>
      </div>

      <div className="cc-kpi-strip">
        <StatTile label="Automated tests" value={s.tests_discovered ?? 0} icon={FlaskConical} tone="blue" hint={`${s.test_files ?? 0} files, ${s.tests_statically_skipped ?? 0} skipped; not executed`} onClick={() => go('tests')} />
        <StatTile label="Migrations" value={s.migrations ?? 0} icon={Database} tone="violet" hint={`${s.database_tables ?? 0} tables`} onClick={() => go('database')} />
        <StatTile label="Open security findings" value={openFindings} icon={ShieldAlert} tone={s.open_findings_by_severity?.critical || s.open_findings_by_severity?.high ? 'red' : 'amber'}
          hint={SEV_ORDER.filter((k) => s.open_findings_by_severity?.[k]).map((k) => `${s.open_findings_by_severity![k]} ${k}`).join(', ') || 'none'} onClick={() => go('security')} />
        {!generic && <StatTile label="Background workers" value={s.background_workers ?? 0} icon={Boxes} tone="accent" hint={`${s.background_task_call_sites ?? 0} task launch sites (inferred by class name)`} onClick={() => go('backend')} />}
        {!generic && <StatTile label="Broken components" value={s.broken_components ?? 0} icon={GitBranch} tone={s.broken_components ? 'red' : 'green'} hint="unresolved API client import" onClick={() => go('frontend')} />}
        <StatTile label="Pending audit tasks" value={s.pending_audit_tasks ?? 0} icon={Activity} tone={s.pending_audit_tasks ? 'amber' : 'green'} hint="stages not complete in this run" onClick={() => go('runs')} />
      </div>
    </div>
  );
}
