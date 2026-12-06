'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { platformAuditApi } from '@/lib/api/platform-audit';
import { useSelectedRun } from '@/lib/platform-audit/selectedRun';
import { RunScopeBar } from '@/components/features/platform-audit/RunLauncher';
import { Radar } from 'lucide-react';
import { ConsoleHeader, Pill, TabRail } from '@/components/console';
import { ApiExplorer } from '@/components/features/platform-audit/ApiExplorer';
import { ArchitectureExplorer } from '@/components/features/platform-audit/ArchitectureExplorer';
import { AssessmentView } from '@/components/features/platform-audit/AssessmentView';
import { DatabaseExplorer } from '@/components/features/platform-audit/DatabaseExplorer';
import { FindingsView } from '@/components/features/platform-audit/FindingsView';
import { ActivityLog } from '@/components/features/platform-audit/ActivityLog';
import { BackendInventory, EngineInventory, FrontendInventory, RepositoryInventory, TestCoverage } from '@/components/features/platform-audit/InventoryViews';
import { ConfigView, EvidenceExplorer, ReportsView, RunsView } from '@/components/features/platform-audit/OtherViews';
import { Overview, TabId } from '@/components/features/platform-audit/Overview';

const TABS: { id: TabId; label: string }[] = [
  { id: 'overview', label: 'Platform Overview' },
  { id: 'repositories', label: 'Repositories' },
  { id: 'architecture', label: 'Architecture Explorer' },
  { id: 'frontend', label: 'Frontend Inventory' },
  { id: 'backend', label: 'Backend Inventory' },
  { id: 'apis', label: 'API Explorer' },
  { id: 'database', label: 'Database Explorer' },
  { id: 'engines', label: 'Security Engines' },
  { id: 'attack-graph', label: 'Attack Graph Assessment' },
  { id: 'purple-team', label: 'Purple Team Assessment' },
  { id: 'security', label: 'Security Audit' },
  { id: 'debt', label: 'Technical Debt' },
  { id: 'tests', label: 'Test Coverage' },
  { id: 'evidence', label: 'Evidence Explorer' },
  { id: 'runs', label: 'Audit Runs' },
  { id: 'reports', label: 'Audit Reports' },
  { id: 'activity', label: 'Activity Log' },
  { id: 'config', label: 'Audit Configuration' },
];
const IDS = new Set<string>(TABS.map((t) => t.id));

/** Tab lives in the URL hash so links, reloads and the back button keep context. */
function useTab(): [TabId, (t: TabId) => void] {
  const [tab, setTabState] = useState<TabId>('overview');
  useEffect(() => {
    const read = () => {
      const h = window.location.hash.replace('#', '');
      setTabState((IDS.has(h) ? h : 'overview') as TabId);
    };
    read();
    window.addEventListener('hashchange', read);
    return () => window.removeEventListener('hashchange', read);
  }, []);
  const setTab = useCallback((t: TabId) => {
    window.location.hash = t;
    setTabState(t);
  }, []);
  return [tab, setTab];
}

/** Tabs that only make sense for this platform's own codebase (the generic discoverers do not produce them). */
const PLATFORM_ONLY = new Set<string>(['attack-graph', 'purple-team']);

export default function PlatformAuditPage() {
  const [tab, setTab] = useTab();
  const [crumb, setCrumb] = useState<string | null>(null);
  const onCrumb = useCallback((c: string | null) => setCrumb(c), []);
  const qc = useQueryClient();
  const selectedRun = useSelectedRun();
  const summary = useQuery({ queryKey: ['pa', 'summary'], queryFn: () => platformAuditApi.summary(), refetchInterval: 15000 });
  const generic = summary.data?.profile === 'generic';
  const tabs = TABS.filter((t) => !(generic && PLATFORM_ONLY.has(t.id))).map((t) => (generic && t.id === 'engines' ? { ...t, label: 'Code Modules' } : t));
  // A run-specific tab that is hidden for the run in view must not stay open (its content would be empty).
  useEffect(() => { if (generic && PLATFORM_ONLY.has(tab)) setTab('overview'); }, [generic, tab, setTab]);
  // Switching the audit in view: drop every cached run-specific answer so no screen shows the previous run's data.
  const first = useRef(true);
  useEffect(() => {
    if (first.current) { first.current = false; return; }
    qc.resetQueries({ predicate: (q) => q.queryKey[0] === 'pa' && !['permissions', 'config', 'runs', 'runs-for-report', 'run'].includes(String(q.queryKey[1])) });
  }, [selectedRun, qc]);
  const label = tabs.find((t) => t.id === tab)?.label ?? '';
  useEffect(() => setCrumb(null), [tab]);
  const target = summary.data?.target;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Platform Intelligence', label, ...(crumb ? [crumb] : [])]}
        title="Platform Intelligence"
        icon={Radar}
        subtitle={<>Static, read-only inventory of {target?.name && target.type !== 'self' ? <b>{target.name}</b> : 'this platform'}&apos;s code, APIs, schema and {generic ? 'modules' : 'engines'}. Audit this platform, a public git repository, a ZIP of your own project or an approved server folder from Audit Runs. Nothing is executed; test results are unknown unless you upload a test report.</>}
        pills={<>
          <Pill tone="live" dot>Static analysis</Pill>
          {target?.name && <Pill tone="accent">{target.name}</Pill>}
        </>}
      />
      <RunScopeBar />
      <TabRail ariaLabel="Platform audit sections" active={tab} onChange={(id) => setTab(id as TabId)} tabs={tabs.map((t) => ({ id: t.id, label: t.label }))} />      <main>
        {tab === 'overview' && <Overview go={setTab} />}
        {tab === 'repositories' && <RepositoryInventory onCrumb={onCrumb} />}
        {tab === 'architecture' && <ArchitectureExplorer />}
        {tab === 'frontend' && <FrontendInventory onCrumb={onCrumb} />}
        {tab === 'backend' && <BackendInventory onCrumb={onCrumb} />}
        {tab === 'apis' && <ApiExplorer onCrumb={onCrumb} />}
        {tab === 'database' && <DatabaseExplorer onCrumb={onCrumb} />}
        {tab === 'engines' && <EngineInventory onCrumb={onCrumb} />}
        {tab === 'attack-graph' && <AssessmentView assessmentKey="attack_graph" findingComponents={[]} factualKinds={['attack_graph']} />}
        {tab === 'purple-team' && <AssessmentView assessmentKey="purple_team" findingComponents={['purple-team']} factualKinds={['purple_team']} />}
        {tab === 'security' && (
          <div className="space-y-4">
            <AssessmentView assessmentKey="auth_controls" findingComponents={[]} />
            <FindingsView kind="finding" onCrumb={onCrumb} />
          </div>
        )}
        {tab === 'debt' && <FindingsView kind="technical_debt" onCrumb={onCrumb} />}
        {tab === 'tests' && <TestCoverage />}
        {tab === 'evidence' && <EvidenceExplorer />}
        {tab === 'runs' && <RunsView go={setTab} />}
        {tab === 'reports' && <ReportsView />}
        {tab === 'activity' && <ActivityLog />}
        {tab === 'config' && <ConfigView />}
      </main>
    </div>
  );
}
