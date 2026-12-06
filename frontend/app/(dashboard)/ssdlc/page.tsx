'use client';

import { FormEvent, useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FlaskConical, Plus, ShieldCheck, ClipboardCheck, Rocket } from 'lucide-react';
import { ConsoleHeader, Panel, Pill, ListInsights } from '@/components/console';
import './soma.css';
import { NeonButton } from '@/components/ui/NeonButton';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { TenantGate } from '@/components/features/workspaces/TenantGate';
import { saasIntakeApi } from '@/lib/api/saas-intake';
import { ssdlcApi, type ScanSource, type SSDLCWorkspace } from '@/lib/api/ssdlc';
import { ActivityTimeline } from './components/ActivityTimeline';
import { AiPanel } from './components/AiPanel';
import { CompliancePanel } from './components/CompliancePanel';
import { FindingsPanel } from './components/FindingsPanel';
import { SomaHero } from './components/SomaHero';
import { InventoryPanel } from './components/InventoryPanel';
import { PipelinePanel } from './components/PipelinePanel';
import { PhaseBoard, type JumpTarget } from './components/PhaseBoard';
import { ReleasePanel } from './components/ReleasePanel';
import { ScanPanel } from './components/ScanPanel';
import { SummaryPanel } from './components/SummaryPanel';
import { ThreatModelPanel } from './components/ThreatModelPanel';
import { TrendPanel } from './components/TrendPanel';
import { apiErrorMessage, inputClass, timeAgo } from './components/helpers';

type Tab = 'overview' | 'controls' | 'findings' | 'compliance' | 'trends' | 'release';

const ONBOARDING = [
  { icon: Plus, title: 'Create a workspace', text: 'One workspace per release. Link a SaaS intake to scope testing and generate a threat model.' },
  { icon: FlaskConical, title: 'Attach completed scans', text: 'SAST, SCA, secrets, container and DAST results pass their controls and import findings automatically.' },
  { icon: ClipboardCheck, title: 'Attest manual controls', text: 'Requirements and design controls take a reference and notes from a reviewer.' },
  { icon: Rocket, title: 'Clear the gate', text: 'Triage and retest findings, then record an approval, or a time-boxed exception, to release.' },
];

export default function SSDLCPage() {
  return (
    <TenantGate>
      <ReleaseAssurance />
    </TenantGate>
  );
}

function ReleaseAssurance() {
  const qc = useQueryClient();
  const [selected, setSelected] = useState<string>();
  const [tab, setTab] = useState<Tab>('overview');
  const [name, setName] = useState('');
  const [release, setRelease] = useState('');
  const [intakeId, setIntakeId] = useState('');
  const [scanSource, setScanSource] = useState<ScanSource>('sast');
  const [detected, setDetected] = useState<{ workspaceId: string; rows: Array<Record<string, unknown>> }>();
  const scanRef = useRef<HTMLDivElement>(null);
  const aiRef = useRef<HTMLDivElement>(null);

  // Deep link: /ssdlc?workspace=<id> (used by SaaS Intake).
  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('workspace');
    if (id) setSelected(id);
  }, []);

  const { data: workspaces = [], isLoading } = useQuery({ queryKey: ['ssdlc'], queryFn: ssdlcApi.list });
  const { data: intakes = [] } = useQuery({ queryKey: ['saas-intake', 'picker'], queryFn: () => saasIntakeApi.list({ limit: 50 }), retry: false });
  const activeId = selected ?? workspaces[0]?.id;
  const { data: detail } = useQuery({ queryKey: ['ssdlc', activeId], queryFn: () => ssdlcApi.get(activeId!), enabled: !!activeId });
  const { data: gate } = useQuery({ queryKey: ['ssdlc-gate', activeId], queryFn: () => ssdlcApi.releaseGate(activeId!), enabled: !!activeId });

  const refresh = () => {
    for (const key of ['ssdlc', 'ssdlc-gate', 'ssdlc-summary', 'ssdlc-compliance', 'ssdlc-trend', 'ssdlc-compare']) {
      qc.invalidateQueries({ queryKey: [key] });
    }
  };

  const create = useMutation({
    mutationFn: () => ssdlcApi.create({ name: name.trim(), release_name: release.trim(), intake_id: intakeId || undefined }),
    onSuccess: (w) => {
      setSelected(w.id);
      setTab('overview');
      setName('');
      setRelease('');
      setIntakeId('');
      refresh();
    },
  });

  const active: SSDLCWorkspace | undefined = detail ?? workspaces.find((w) => w.id === activeId);
  const linkedIntake = intakes.find((i) => i.id === active?.intake_id);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (name.trim().length >= 2) create.mutate();
  };

  const jump = (target: JumpTarget) => {
    if (target.to === 'scan') setScanSource(target.source);
    setTab(target.to === 'release' ? 'release' : 'controls');
    if (target.to !== 'release') {
      const ref = target.to === 'scan' ? scanRef : aiRef;
      setTimeout(() => ref.current?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 60);
    }
  };

  if (isLoading) return <LoadingSpinner />;

  const openFindings = (active?.findings ?? []).filter((f) => f.status !== 'closed').length;

  const TABS: Array<{ id: Tab; label: string; count?: number }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'controls', label: 'Controls' },
    { id: 'findings', label: 'Findings', count: openFindings || undefined },
    { id: 'compliance', label: 'Compliance' },
    { id: 'trends', label: 'Trends' },
    { id: 'release', label: 'Release' },
  ];

  return (
    <div className="console-stack sdl-root">
      <ConsoleHeader
        icon={ShieldCheck}
        crumbs={['Assurance', 'Secure SDLC']}
        title="Release assurance workspace"
        subtitle="Evidence-led security gates from requirements to continuous retest, including AI/ML assurance."
        pills={
          <>
            <Pill dot tone="live">{workspaces.length} workspace{workspaces.length === 1 ? '' : 's'}</Pill>
            {active && <Pill tone={active.risk_summary.release_blocked ? 'warn' : 'live'}>{active.risk_summary.coverage_percent}% coverage</Pill>}
            {linkedIntake && <Pill tone="accent">Intake: {linkedIntake.name}</Pill>}
          </>
        }
      />
      <ListInsights rows={workspaces} label="release assurance workspace" />

      <Panel title="New workspace">
        <form onSubmit={submit} className="flex flex-wrap gap-3">
          <input value={name} onChange={(e) => setName(e.target.value)} className={`${inputClass} min-w-60 flex-1`} placeholder="Workspace name, e.g. Payments API release" aria-label="Workspace name" />
          <input value={release} onChange={(e) => setRelease(e.target.value)} className={inputClass} placeholder="Release, e.g. v2.4.0" aria-label="Release" />
          <select value={intakeId} onChange={(e) => setIntakeId(e.target.value)} className={inputClass} aria-label="Linked SaaS intake">
            <option value="">No linked intake</option>
            {intakes.map((i) => (
              <option key={i.id} value={i.id}>{i.name} · {i.readiness?.completion_percent ?? 0}% ready</option>
            ))}
          </select>
          <NeonButton type="submit" disabled={name.trim().length < 2} isLoading={create.isPending}>
            <Plus className="mr-2 h-4 w-4" />Create workspace
          </NeonButton>
        </form>
        {create.isError && <p className="mt-2 text-sm text-error">{apiErrorMessage(create.error, 'Could not create the workspace. Check permissions.')}</p>}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
        <Panel title="Workspaces" className="h-fit">
          <div className="space-y-2">
            {workspaces.map((w) => (
              <button
                key={w.id}
                type="button"
                onClick={() => setSelected(w.id)}
                className={`w-full rounded p-3 text-left ${activeId === w.id ? 'bg-primary/15 ring-1 ring-primary/40' : 'bg-veil/5 hover:bg-veil/10'}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-text-primary">{w.name}</span>
                  <span className={`h-2 w-2 shrink-0 rounded-full ${w.risk_summary.release_blocked ? 'bg-red-400' : 'bg-green-400'}`} aria-hidden />
                </div>
                <div className="mt-1 text-xs text-text-secondary">
                  {w.release_name || 'No release'} · {w.risk_summary.coverage_percent}% controls · {timeAgo(w.updated_at)}
                </div>
              </button>
            ))}
            {!workspaces.length && <p className="text-sm text-text-secondary">No workspaces yet.</p>}
          </div>
        </Panel>

        {active ? (
          <main className="min-w-0 space-y-4">
            <div className="sdl-tabs" role="tablist" aria-label="Release assurance views">
              {TABS.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={tab === t.id}
                  onClick={() => setTab(t.id)}
                >
                  {t.label}
                  {t.count ? <span className="sdl-tab-count">{t.count}</span> : null}
                </button>
              ))}
            </div>

            {tab === 'overview' && (
              <>
                <SomaHero ws={active} gate={gate} />
                <SummaryPanel workspaceId={active.id} />
                <ActivityTimeline ws={active} />
              </>
            )}
            {tab === 'controls' && (
              <>
                <PhaseBoard ws={active} onJump={jump} onChanged={refresh} />
                <ThreatModelPanel ws={active} onChanged={refresh} />
                <div ref={scanRef}>
                  <ScanPanel workspaceId={active.id} source={scanSource} onSourceChange={setScanSource} onChanged={refresh} />
                </div>
                <PipelinePanel key={`pipeline-${active.id}`} ws={active} intake={linkedIntake} onChanged={refresh} />
                <div ref={aiRef} className="space-y-4">
                  <AiPanel
                    key={`ai-${active.id}`}
                    workspaceId={active.id}
                    onChanged={refresh}
                    onDetected={(rows) => setDetected({ workspaceId: active.id, rows })}
                  />
                  <InventoryPanel
                    key={`inventory-${active.id}`}
                    ws={active}
                    suggestions={detected?.workspaceId === active.id ? detected.rows : undefined}
                    onChanged={refresh}
                  />
                </div>
              </>
            )}
            {tab === 'findings' && <FindingsPanel workspaceId={active.id} findings={active.findings ?? []} onChanged={refresh} />}
            {tab === 'compliance' && <CompliancePanel workspaceId={active.id} />}
            {tab === 'trends' && <TrendPanel ws={active} workspaces={workspaces} />}
            {tab === 'release' && <ReleasePanel workspaceId={active.id} gate={gate} onChanged={refresh} />}
          </main>
        ) : (
          <Panel title="How Secure SDLC works" subtitle="Select or create a workspace to begin lifecycle assurance.">
            <ol className="grid gap-3 md:grid-cols-2">
              {ONBOARDING.map((step, i) => (
                <li key={step.title} className="flex gap-3 rounded bg-veil/5 p-4">
                  <step.icon className="mt-0.5 h-5 w-5 shrink-0 text-primary" aria-hidden />
                  <div>
                    <p className="text-sm font-semibold text-text-primary">{i + 1}. {step.title}</p>
                    <p className="mt-1 text-sm text-text-secondary">{step.text}</p>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
        )}
      </div>
    </div>
  );
}
