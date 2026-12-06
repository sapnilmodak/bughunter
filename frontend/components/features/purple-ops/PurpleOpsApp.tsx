'use client';

import { useState } from 'react';
import Link from 'next/link';
import { AdvisoryLookup } from '@/components/features/AdvisoryLookup';
import { ShieldCheck } from 'lucide-react';
import { ConsoleHeader, Pill, TabRail } from '@/components/console';
import { GlassCard } from '@/components/ui/GlassCard';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { Empty, ErrorBox } from '@/components/features/platform-audit/shared';
import { WorkspaceSelect, useWorkspace } from '@/components/features/campaigns/common';
import { Row } from '@/lib/api/purple-ops';
import { CampaignStudio, CommandCenter, Navigator, ThreatProfiles } from './IntelTabs';
import { ControlCenter, DetectionStudio, TelemetryExplorer } from './EngineeringTabs';
import { Analytics, Continuous, GapCenter, Reports, ValidationCenter } from './OperationsTabs';
import { GraphExplorer } from './GraphTab';
import { Mappings } from './MappingsTab';

const TABS = [
  ['command', 'Command center'], ['navigator', 'ATT&CK navigator'], ['profiles', 'Threat profiles'], ['mappings', 'Technique mappings'], ['campaigns', 'Campaign studio'], ['rules', 'Detection engineering'], ['controls', 'Security controls'],
  ['telemetry', 'Telemetry'], ['validations', 'Validation center'], ['gaps', 'Detection gaps'], ['graph', 'Coverage graph'], ['analytics', 'Effectiveness'], ['continuous', 'Continuous validation'], ['reports', 'Reports'],
] as const;

export function PurpleOpsApp() {
  const { ws, setWs, list, isLoading, error, refetch } = useWorkspace();
  const [tab, setTab] = useState<string>('command');
  const [filter, setFilter] = useState<Row>({});
  const go = (t: string, f?: Row) => { setFilter(f ?? {}); setTab(t); };
  return (
    <div className="console-stack">
      <AdvisoryLookup workspace={ws} />
      <ConsoleHeader
        crumbs={['Operations', 'Purple Team Validation']}
        title="Purple Team Validation"
        icon={ShieldCheck}
        subtitle="Evidence-backed validation of detection, prevention and response. The platform runs no attack: authorized people perform approved, non-destructive checks, and every result comes from recorded telemetry. A rule or a mapping alone is never counted as coverage."
        pills={<Pill tone="live" dot>Campaign-governed</Pill>}
        actions={<WorkspaceSelect ws={ws} setWs={(w) => { setWs(w); setFilter({}); }} list={list} />}
      />
      {isLoading ? <LoadingSpinner /> : error ? <ErrorBox error={error} onRetry={() => refetch()} /> : !ws ? <GlassCard><Empty>No workspace available. <Link href="/workspaces" className="text-accent underline">Create one under Workspaces first.</Link></Empty></GlassCard> : (
        <main className="min-w-0">
          <TabRail ariaLabel="Purple team sections" active={tab} onChange={(id) => go(id)} tabs={TABS.map(([id, label]) => ({ id, label }))} />
          <div key={`${ws}:${tab}`} className="mt-4">
            {tab === 'command' && <CommandCenter ws={ws} go={go} />}
            {tab === 'navigator' && <Navigator ws={ws} />}
            {tab === 'profiles' && <ThreatProfiles ws={ws} />}
            {tab === 'mappings' && <Mappings ws={ws} />}
            {tab === 'campaigns' && <CampaignStudio ws={ws} go={go} />}
            {tab === 'rules' && <DetectionStudio ws={ws} />}
            {tab === 'controls' && <ControlCenter ws={ws} />}
            {tab === 'telemetry' && <TelemetryExplorer ws={ws} />}
            {tab === 'validations' && <ValidationCenter ws={ws} initial={filter.validation_id} />}
            {tab === 'gaps' && <GapCenter ws={ws} initialStatus={filter.status} />}
            {tab === 'graph' && <GraphExplorer ws={ws} />}
            {tab === 'analytics' && <Analytics ws={ws} />}
            {tab === 'continuous' && <Continuous ws={ws} />}
            {tab === 'reports' && <Reports ws={ws} />}
          </div>
        </main>
      )}
    </div>
  );
}
