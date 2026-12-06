'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BrainCircuit, GitBranch, RefreshCw, Trash2, Zap } from 'lucide-react';
import { LoadingSpinner } from '@/components/ui/LoadingSpinner';
import { NeonButton } from '@/components/ui/NeonButton';
import { Panel, Segmented } from '@/components/console';
import { saasThreatModelsApi, type SaaSThreatModel, type StrideThreat, type ThreatStatus } from '@/lib/api/saas-threat-models';
import { Chip, Drawer, EmptyState, MiniStat, RelTime, TableShell, Trunc } from './ui';

const STATUS_TONE: Record<string, 'success' | 'error' | 'warn' | 'info'> = {
  validated: 'success', refuted: 'error', false_positive: 'warn', candidate: 'info',
};

type View = 'overview' | 'threats' | 'backlog';

export function ThreatModelWorkbench({
  selectedId,
  model,
  models,
  isLoading,
  isGenerating,
  isDeleting,
  onGenerate,
  onSelect,
  onDelete,
}: {
  selectedId: string | null;
  model: SaaSThreatModel | null;
  models: SaaSThreatModel[];
  isLoading: boolean;
  isGenerating: boolean;
  isDeleting: boolean;
  onGenerate: (useEvidence: boolean) => void;
  onSelect: (id: string) => void;
  onDelete: (id: string) => void;
}) {
  const [view, setView] = useState<View>('overview');
  const [openThreat, setOpenThreat] = useState<StrideThreat | null>(null);
  const [useEvidence, setUseEvidence] = useState(true);
  const queryClient = useQueryClient();
  const evidence = model?.generation_context?.evidence;
  const evidenceOn = model?.generation_context?.mode === 'evidence';

  const freshness = useQuery({
    queryKey: ['saas-threat-model-freshness', model?.id],
    queryFn: () => saasThreatModelsApi.freshness(model!.id),
    enabled: Boolean(model?.id && evidenceOn),
    staleTime: 60_000,
  });

  const statusMutation = useMutation({
    mutationFn: (v: { threatId: string; status: ThreatStatus }) =>
      saasThreatModelsApi.setThreatStatus(model!.id, v.threatId, v.status),
    onSuccess: (updated) => {
      setOpenThreat((prev) => prev ? (updated.stride_threats.find((t) => t.id === prev.id) || prev) : prev);
      queryClient.invalidateQueries({ queryKey: ['saas-threat-models'] });
    },
  });

  const [validationNote, setValidationNote] = useState<string | null>(null);
  const validateMutation = useMutation({
    mutationFn: (threatId: string) => saasThreatModelsApi.validateThreat(model!.id, threatId),
    onSuccess: (res) => {
      setValidationNote(`${res.validation.outcome}${res.validation.reason ? ' — ' + res.validation.reason : ''}`);
      setOpenThreat((prev) => prev ? (res.model.stride_threats.find((t) => t.id === prev.id) || prev) : prev);
      queryClient.invalidateQueries({ queryKey: ['saas-threat-models'] });
    },
    onError: () => setValidationNote('Validation request failed.'),
  });

  const strideCounts = (model?.stride_threats || []).reduce<Record<string, number>>((acc, threat) => {
    acc[threat.stride] = (acc[threat.stride] || 0) + 1;
    return acc;
  }, {});
  const riskFor = (threatId: string) => model?.risk_register.find((item) => item.linked_threat_id === threatId);
  const maxStride = Math.max(1, ...Object.values(strideCounts));

  return (
    <Panel
      title="Threat Modeling Workbench"
      icon={BrainCircuit}
      subtitle="STRIDE, PASTA, MITRE, DFD, trust boundaries, and validation backlog."
      aside={
        <>
          <label className="inline-flex items-center gap-1.5 text-xs text-text-muted" title="Build the DFD and per-element STRIDE from recorded ASM assets for this intake's domains, not just the questionnaire.">
            <input type="checkbox" checked={useEvidence} onChange={(e) => setUseEvidence(e.target.checked)} className="h-3.5 w-3.5 accent-accent" />
            Use ASM evidence
          </label>
          <NeonButton size="sm" variant="secondary" onClick={() => onGenerate(useEvidence)} disabled={!selectedId} isLoading={isGenerating}>
            <Zap className="mr-1.5 h-4 w-4" />
            Generate
          </NeonButton>
          {model ? (
            <Link href={`/saas-threat-models/${model.id}`} className="inline-flex h-8 items-center rounded-lg border border-accent/40 px-3 text-sm text-accent hover:bg-accent/10">
              Open graph workspace
            </Link>
          ) : null}
          {model ? (
            <NeonButton size="sm" variant="danger" onClick={() => onDelete(model.id)} isLoading={isDeleting}>
              <Trash2 className="mr-1.5 h-4 w-4" />
              Delete model
            </NeonButton>
          ) : null}
        </>
      }
    >
      <div className="space-y-5">
        <div className="space-y-2">
          <p className="text-[11px] font-medium uppercase tracking-wide text-text-muted">Models</p>
          <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {isLoading ? <LoadingSpinner size="sm" /> : null}
          {models.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              aria-pressed={model?.id === item.id}
              className={`w-full rounded-lg border px-3 py-2.5 text-left transition ${
                model?.id === item.id ? 'border-accent/60 bg-accent/[0.06]' : 'border-veil/10 bg-veil/[0.02] hover:border-veil/25'
              }`}
            >
              <p className="truncate text-sm font-medium text-text-primary" title={item.name}>{item.name}</p>
              <p className="mt-1 flex items-center justify-between text-xs text-text-muted">
                <span>{item.stride_threats.length} threats / {item.risk_register.length} risks</span>
                <RelTime value={item.updated_at} />
              </p>
            </button>
          ))}
          {!isLoading && !models.length ? <p className="rounded-lg border border-dashed border-veil/15 px-3 py-4 text-center text-xs text-text-muted">No threat model generated for this intake.</p> : null}
          </div>
        </div>

        {model ? (
          <div className="min-w-0 space-y-4">
            {evidenceOn ? (
              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/[0.06] px-3 py-2.5 text-xs text-text-secondary">
                <p className="flex items-center gap-2 font-medium text-emerald-400">
                  Evidence-driven model
                  {freshness.data?.stale ? (
                    <button type="button" onClick={() => onGenerate(true)} className="inline-flex items-center gap-1 rounded-full border border-amber-400/40 bg-amber-400/10 px-2 py-0.5 text-[11px] font-medium text-amber-300" title={freshness.data.reason}>
                      <RefreshCw className="h-3 w-3" /> Stale — regenerate
                    </button>
                  ) : freshness.data ? (
                    <span className="text-[11px] font-normal text-text-muted">up to date</span>
                  ) : null}
                </p>
                <p className="mt-1 text-text-muted">
                  Built from recorded ASM assets ({evidence?.asset_stats?.total ?? 0} assets, {evidence?.asset_stats?.high_or_critical ?? 0} high/critical) for {(evidence?.root_targets || []).join(', ') || 'declared domains'}.
                  {(evidence?.detected_versions?.length ? evidence.detected_versions : evidence?.detected_components)?.length ? ` Detected: ${(evidence?.detected_versions?.length ? evidence.detected_versions : evidence?.detected_components)!.join(', ')}.` : ''}
                </p>
                {evidence?.reconciliation?.notes?.length ? (
                  <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-amber-300/90">
                    {evidence.reconciliation.notes.map((n, i) => <li key={i}>{n}</li>)}
                  </ul>
                ) : null}
              </div>
            ) : model.generation_context?.mode === 'template' ? (
              <div className="rounded-lg border border-amber-500/25 bg-amber-500/[0.05] px-3 py-2 text-xs text-amber-200/90">
                Template model (no ASM evidence used{evidence?.note ? `: ${evidence.note}` : ''}). Run recon on the domains, then regenerate with &ldquo;Use ASM evidence&rdquo; for an evidence-driven DFD and per-element STRIDE.
              </div>
            ) : null}
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <MiniStat label="DFD Nodes" value={model.dfd.nodes.length} tone="accent" />
              <MiniStat label="Flows" value={model.dfd.edges.length} tone="accent" />
              <MiniStat label="Boundaries" value={model.trust_boundaries.length} tone="accent" />
              <MiniStat label="Validation Items" value={model.validation_backlog?.length || model.risk_register.length} tone="error" />
            </div>

            <Segmented
              size="sm"
              value={view}
              onChange={setView}
              options={[
                { id: 'overview', label: 'Overview' },
                { id: 'threats', label: `Threats (${model.stride_threats.length})` },
                { id: 'backlog', label: 'Controls & backlog' },
              ]}
            />

            {view === 'overview' ? (
              <div className="space-y-4">
                <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                  <div className="mb-3 flex items-center gap-2">
                    <GitBranch className="h-4 w-4 text-accent" />
                    <h3 className="text-sm font-medium text-text-primary">Data Flow Diagram</h3>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {model.dfd.canonical_flow.map((node, index) => (
                      <div key={`${node}-${index}`} className="flex items-center gap-2">
                        <Chip tone="accent" className="px-2.5 py-1 text-xs">{node}</Chip>
                        {index < model.dfd.canonical_flow.length - 1 ? <span className="text-text-muted">-&gt;</span> : null}
                      </div>
                    ))}
                  </div>
                  <div className="mt-4 grid gap-2 md:grid-cols-2">
                    {model.dfd.edges.map((edge, index) => (
                      <div key={`${edge.source}-${edge.target}-${index}`} className="rounded-lg border border-veil/10 px-3 py-2">
                        <p className="truncate text-xs text-text-primary" title={`${edge.source} -> ${edge.target}`}>{edge.source} -&gt; {edge.target}</p>
                        <p className="truncate text-xs text-text-muted">{edge.boundary} / {edge.protocol}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="grid gap-4 xl:grid-cols-2">
                  <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                    <h3 className="mb-3 text-sm font-medium text-text-primary">STRIDE Coverage</h3>
                    <div className="space-y-2.5">
                      {Object.entries(strideCounts).map(([name, count]) => (
                        <div key={name} className="flex items-center gap-3">
                          <span className="w-36 shrink-0 truncate text-xs text-text-secondary" title={name}>{name}</span>
                          <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-veil/10">
                            <span className="block h-full rounded-full bg-accent" style={{ width: `${(count / maxStride) * 100}%` }} />
                          </span>
                          <span className="w-6 text-right text-sm font-medium tabular-nums text-accent">{count}</span>
                        </div>
                      ))}
                      {!Object.keys(strideCounts).length ? <p className="text-xs text-text-muted">No STRIDE threats in this model.</p> : null}
                    </div>
                  </div>
                  <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                    <h3 className="mb-3 text-sm font-medium text-text-primary">PASTA Stages</h3>
                    <ol className="space-y-2">
                      {model.pasta_stages.map((stage) => (
                        <li key={stage.stage} className="flex items-start gap-3">
                          <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded bg-veil/10 font-code text-[11px] text-text-secondary">{stage.stage}</span>
                          <div className="min-w-0">
                            <p className="text-xs font-medium text-text-primary">{stage.stage}. {stage.name}</p>
                            <p className="truncate text-xs text-text-muted" title={stage.output.slice(0, 3).join(', ')}>{stage.output.slice(0, 3).join(', ')}</p>
                          </div>
                        </li>
                      ))}
                    </ol>
                  </div>
                </div>
              </div>
            ) : null}

            {view === 'threats' ? (
              <div className="rounded-lg border border-veil/10">
                <div className="border-b border-veil/10 px-4 py-3">
                  <h3 className="text-sm font-medium text-text-primary">Threats, MITRE Mapping, Validation Backlog</h3>
                </div>
                <div className="p-3">
                  {model.stride_threats.length === 0 ? (
                    <EmptyState title="No threats generated" hint="Regenerate the model after completing the intake." />
                  ) : (
                    <TableShell minWidth={760} maxHeight={520}>
                      <thead>
                        <tr>
                          <th>STRIDE / boundary</th>
                          <th>Scenario</th>
                          <th>MITRE</th>
                          <th>Status</th>
                          <th className="num">Risk</th>
                        </tr>
                      </thead>
                      <tbody>
                        {model.stride_threats.map((threat) => {
                          const risk = riskFor(threat.id);
                          const score = risk?.score || 0;
                          return (
                            <tr key={threat.id} className="cursor-pointer" onClick={() => setOpenThreat(threat)}>
                              <td className="max-w-[200px]">
                                <button
                                  type="button"
                                  onClick={(event) => {
                                    event.stopPropagation();
                                    setOpenThreat(threat);
                                  }}
                                  className="block max-w-full truncate text-left font-medium text-text-primary hover:text-accent"
                                  title={`${threat.stride} / ${threat.boundary}`}
                                >
                                  {threat.stride} / {threat.boundary}
                                </button>
                              </td>
                              <td className="max-w-[260px]">
                                <Trunc text={threat.scenario} className="text-text-secondary" />
                              </td>
                              <td>
                                <div className="flex flex-nowrap gap-1">
                                  {(threat.mitre_techniques || []).slice(0, 2).map((technique) => (
                                    <Chip key={technique.technique_id} tone="info" title={`${technique.technique_id} ${technique.name}`}>
                                      {technique.technique_id}
                                    </Chip>
                                  ))}
                                  {(threat.mitre_techniques || []).length > 2 ? <Chip>+{threat.mitre_techniques.length - 2}</Chip> : null}
                                </div>
                              </td>
                              <td>
                                <Chip tone="success">{risk?.status || 'needs-validation'}</Chip>
                              </td>
                              <td className="num">
                                <Chip tone={score >= 8 ? 'error' : 'warn'}>Risk {score}</Chip>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </TableShell>
                  )}
                </div>
              </div>
            ) : null}

            {view === 'backlog' ? (
              <div className="grid gap-4 xl:grid-cols-3">
                <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                  <h3 className="mb-3 text-sm font-medium text-text-primary">Abuse Cases</h3>
                  <ul className="space-y-2">
                    {(model.abuse_cases || []).map((item) => (
                      <li key={item.id} className="rounded-lg border border-veil/10 px-3 py-2">
                        <p className="truncate text-xs font-medium text-text-primary" title={item.title}>{item.title}</p>
                        <p className="mt-0.5 truncate text-xs text-text-muted" title={item.actor}>{item.actor}</p>
                      </li>
                    ))}
                    {!(model.abuse_cases || []).length ? <p className="text-xs text-text-muted">None recorded.</p> : null}
                  </ul>
                </div>
                <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                  <h3 className="mb-3 text-sm font-medium text-text-primary">Control Matrix</h3>
                  <ul className="space-y-2">
                    {(model.control_matrix || []).slice(0, 8).map((item) => (
                      <li key={item.control} className="rounded-lg border border-veil/10 px-3 py-2">
                        <p className="truncate text-xs font-medium text-text-primary" title={item.control}>{item.control}</p>
                        <p className="mt-0.5 truncate text-xs text-text-muted" title={item.covers_stride.join(', ')}>{item.covers_stride.join(', ')}</p>
                      </li>
                    ))}
                    {!(model.control_matrix || []).length ? <p className="text-xs text-text-muted">None recorded.</p> : null}
                  </ul>
                </div>
                <div className="rounded-lg border border-veil/10 bg-veil/[0.02] p-4">
                  <h3 className="mb-3 text-sm font-medium text-text-primary">Validation Backlog</h3>
                  <ul className="space-y-2">
                    {(model.validation_backlog || []).slice(0, 10).map((item) => (
                      <li key={item.id} className="rounded-lg border border-veil/10 px-3 py-2">
                        <p className="truncate text-xs font-medium text-text-primary" title={item.title}>{item.title}</p>
                        <p className="mt-0.5 truncate text-xs text-text-muted">{item.test_type} / {item.manual_gate ? 'manual gate' : 'auto'}</p>
                      </li>
                    ))}
                    {!(model.validation_backlog || []).length ? <p className="text-xs text-text-muted">None recorded.</p> : null}
                  </ul>
                </div>
              </div>
            ) : null}
          </div>
        ) : (
          <div className="rounded-lg border border-dashed border-veil/15 p-8 text-center text-sm text-text-muted">
            Select an intake and generate a model to build the DFD, STRIDE/PASTA analysis, MITRE mapping, and validation backlog.
          </div>
        )}
      </div>

      <Drawer
        open={Boolean(openThreat)}
        onClose={() => setOpenThreat(null)}
        title={openThreat ? `${openThreat.stride} / ${openThreat.boundary}` : 'Threat'}
        subtitle={openThreat?.asset}
      >
        {openThreat ? (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap gap-1.5">
              <Chip tone={(riskFor(openThreat.id)?.score || 0) >= 8 ? 'error' : 'warn'}>Risk {riskFor(openThreat.id)?.score || 0}</Chip>
              <Chip tone={STATUS_TONE[openThreat.status] || 'info'}>{(openThreat.status || 'candidate').replace('_', ' ')}</Chip>
              {openThreat.level ? <Chip tone="info">{openThreat.level}</Chip> : null}
            </div>
            <section>
              <h3 className="mb-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">Validation outcome</h3>
              <div className="flex flex-wrap gap-1.5">
                {(['validated', 'refuted', 'false_positive', 'candidate'] as ThreatStatus[]).map((s) => (
                  <button
                    key={s}
                    type="button"
                    disabled={statusMutation.isPending}
                    onClick={() => statusMutation.mutate({ threatId: openThreat.id, status: s })}
                    className={`rounded-md border px-2 py-1 text-xs capitalize transition disabled:opacity-50 ${
                      openThreat.status === s ? 'border-accent/60 bg-accent/10 text-accent' : 'border-veil/15 text-text-muted hover:border-veil/30'
                    }`}
                  >
                    {s.replace('_', ' ')}
                  </button>
                ))}
              </div>
              <p className="mt-1 text-[11px] text-text-muted">Marks the threat and its linked risk.</p>
              <div className="mt-2 flex items-center gap-2">
                <button
                  type="button"
                  disabled={validateMutation.isPending}
                  onClick={() => { setValidationNote(null); validateMutation.mutate(openThreat.id); }}
                  className="inline-flex items-center gap-1 rounded-md border border-accent/40 px-2 py-1 text-xs text-accent hover:bg-accent/10 disabled:opacity-50"
                  title="Run the matching engine against the threat's real target (authorized-targets only)."
                >
                  <Zap className="h-3.5 w-3.5" /> {validateMutation.isPending ? 'Validating...' : 'Validate live'}
                </button>
                {validationNote ? <span className="text-[11px] text-text-muted">{validationNote}</span> : null}
              </div>
              <p className="mt-1 text-[11px] text-text-muted">Live validation only runs against targets in the authorized-targets allowlist; others are refused without a request.</p>
            </section>
            <section>
              <h3 className="mb-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">Scenario</h3>
              <p className="text-text-secondary">{openThreat.scenario}</p>
            </section>
            <section>
              <h3 className="mb-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">Business impact</h3>
              <p className="text-text-secondary">{openThreat.business_impact}</p>
            </section>
            <section>
              <h3 className="mb-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">MITRE techniques</h3>
              <div className="flex flex-wrap gap-1.5">
                {(openThreat.mitre_techniques || []).map((technique) => (
                  <Chip key={technique.technique_id} tone="info">{technique.technique_id} {technique.name}</Chip>
                ))}
                {!(openThreat.mitre_techniques || []).length ? <span className="text-xs text-text-muted">None mapped.</span> : null}
              </div>
            </section>
            {(openThreat.required_controls || []).length ? (
              <section>
                <h3 className="mb-1 text-[11px] font-medium uppercase tracking-wide text-text-muted">Required controls</h3>
                <ul className="list-disc space-y-0.5 pl-5 text-text-secondary">
                  {openThreat.required_controls.map((control) => (
                    <li key={control}>{control}</li>
                  ))}
                </ul>
              </section>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </Panel>
  );
}
