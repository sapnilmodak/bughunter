'use client';

import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { AlertTriangle, Bot, Layers } from 'lucide-react';
import { ConsoleHeader, StepRibbon } from '@/components/console';
import { workspacesApi } from '@/lib/api/workspaces';
import {
  digitalTwinAiApi,
  digitalTwinApi,
  DT_AI_NOT_MODELED_QUESTIONS,
  DT_AI_QUESTIONS,
  DtAiQuestion,
  DtTwin,
} from '@/lib/api/digital-twin';
import {
  Card,
  Callout,
  CodeBlock,
  EmptyBlock,
  ErrorBlock,
  OptionGrid,
  PanelSkeleton,
  Tag,
  errMsg,
} from '@/components/features/analysis-kit';

const QUESTION_LABELS: Record<string, string> = {
  weakest_covered_critical_services: 'Weakest-covered critical services',
  top_remediation_candidates: 'Top remediation candidates',
  assets_with_stale_evidence: 'Assets with stale evidence',
  snapshot_diff: 'Snapshot diff summary',
  unresolved_detection_gaps: 'Unresolved detection gaps',
  network_segmentation_improvements: 'Network segmentation improvements',
  identity_permission_review: 'Identity permission review',
};
const QUESTION_HINTS: Record<string, string> = {
  weakest_covered_critical_services: 'From this twin’s critical/high business services and their real control-coverage %',
  top_remediation_candidates: 'From the latest stored remediation ranking (never computes a new one)',
  assets_with_stale_evidence: 'From this twin’s stale_assessment exposures',
  snapshot_diff: 'Summarizes a precomputed diff between two of this twin’s snapshots',
  unresolved_detection_gaps: 'From unresolved Purple Team gaps touching this twin’s in-scope assets',
  network_segmentation_improvements: 'Structurally refused: no network/VLAN/firewall topology model exists in this platform',
  identity_permission_review: 'Structurally refused: no deeper identity-permission-review model exists beyond the exposures already surfaced',
};

export default function DigitalTwinAiPage() {
  const [ws, setWs] = useState('');
  const [twinId, setTwinId] = useState('');
  const [question, setQuestion] = useState<string>('');
  const [snapA, setSnapA] = useState('');
  const [snapB, setSnapB] = useState('');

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

  const status = useQuery({
    queryKey: ['dt', ws, 'ai-status'],
    queryFn: () => digitalTwinAiApi.status(ws),
    enabled: Boolean(ws),
  });

  const snapshots = useQuery({
    queryKey: ['dt', ws, twinId, 'snapshots'],
    queryFn: () => digitalTwinApi.listSnapshots(ws, twinId),
    enabled: Boolean(ws && twinId && question === 'snapshot_diff'),
  });

  const ask = useMutation({
    mutationFn: () =>
      digitalTwinAiApi.ask(ws, {
        twin_id: twinId,
        question: question as DtAiQuestion,
        params: question === 'snapshot_diff' ? { snapshot_a: snapA, snapshot_b: snapB } : undefined,
      }),
  });

  const options = useMemo(
    () => [
      ...DT_AI_QUESTIONS.map((q) => ({ value: q as string, label: QUESTION_LABELS[q], hint: QUESTION_HINTS[q] })),
      ...DT_AI_NOT_MODELED_QUESTIONS.map((q) => ({ value: q as string, label: `${QUESTION_LABELS[q]} (not modeled)`, hint: QUESTION_HINTS[q] })),
    ],
    [],
  );

  const needsSnapshots = question === 'snapshot_diff';
  const canAsk = Boolean(ws && twinId && question && (!needsSnapshots || (snapA && snapB)) && status.data?.enabled);

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Digital Twin', 'AI Assistant']}
        title="AI Digital Twin Assistant"
        icon={Bot}
        subtitle="Answers a FIXED set of questions from retrieval-grounded facts only. There is no free-text prompt box and no tool-call surface: the assistant can read the twin's stored data but can never create, approve, deploy, execute or change anything. Every answer is literally marked verified: false."
        actions={
          <label className="flex items-center gap-2 text-xs text-text-secondary">Workspace
            <select aria-label="Workspace" value={ws} onChange={(e) => pickWs(e.target.value)} className="rounded-lg border border-theme bg-transparent px-3 py-1.5 text-sm text-text-primary">
              {(wsList.data?.workspaces ?? []).map((w) => <option key={w.workspace_id} value={w.workspace_id}>{w.name}</option>)}
            </select>
          </label>
        }
      />
      <StepRibbon
        title="Ask flow"
        steps={[
          { label: 'Pick a twin', hint: 'The assistant only reads this twin’s own stored facts' },
          { label: 'Pick a question', hint: 'A closed set - never a free-text prompt' },
          { label: 'Ask', hint: 'Grounded facts in, structured JSON out, always unverified' },
        ]}
      />

      {!ws && <section className="tz-card"><EmptyBlock icon={Bot} title="No workspace selected" text="Pick a workspace above." /></section>}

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

      {ws && (
        <Card title="Assistant status" icon={Bot}>
          {status.isLoading && <PanelSkeleton rows={2} title={false} />}
          {status.isError && <ErrorBlock title="Could not load AI status" message={errMsg(status.error, 'Unknown error')} onRetry={() => status.refetch()} />}
          {status.data && (
            <>
              <div className="flex flex-wrap gap-2">
                <Tag tone={status.data.enabled ? 'green' : 'red'}>{status.data.enabled ? 'enabled' : 'disabled for this workspace'}</Tag>
                {status.data.enabled && <Tag tone={status.data.ready ? 'green' : 'amber'}>{status.data.ready ? 'ready' : 'unreachable'}</Tag>}
                {status.data.provider && <Tag>{status.data.provider}{status.data.model ? ` / ${status.data.model}` : ''}</Tag>}
                <Tag>{status.data.prompt_version}</Tag>
              </div>
              {status.data.reason && <p className="an-item-sub" style={{ marginTop: 6 }}>{status.data.reason}</p>}
              {!status.data.enabled && <p className="an-item-sub" style={{ marginTop: 6 }}>An operator can enable AI assistance for this workspace under Intelligence Settings.</p>}
            </>
          )}
        </Card>
      )}

      {ws && twinId && (
        <Card title="Question" icon={Bot} sub="A fixed, closed set - the backend 422s on anything else">
          <OptionGrid options={options} value={question} onChange={(v) => setQuestion(v)} label="Question" />
          {needsSnapshots && (
            <div className="flex flex-wrap gap-3" style={{ marginTop: 10 }}>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Snapshot A
                <select className="tz-input" value={snapA} onChange={(e) => setSnapA(e.target.value)}>
                  <option value="">Select...</option>
                  {(snapshots.data ?? []).map((s) => <option key={s.dt_snapshot_id} value={s.dt_snapshot_id}>{s.label || s.dt_snapshot_id.slice(0, 8)}</option>)}
                </select>
              </label>
              <label className="flex flex-col gap-1 text-xs text-text-secondary">Snapshot B
                <select className="tz-input" value={snapB} onChange={(e) => setSnapB(e.target.value)}>
                  <option value="">Select...</option>
                  {(snapshots.data ?? []).map((s) => <option key={s.dt_snapshot_id} value={s.dt_snapshot_id}>{s.label || s.dt_snapshot_id.slice(0, 8)}</option>)}
                </select>
              </label>
            </div>
          )}
          <div style={{ marginTop: 12 }}>
            <button type="button" className="tz-btn" disabled={!canAsk || ask.isPending} onClick={() => ask.mutate()}>
              {ask.isPending ? 'Asking...' : 'Ask'}
            </button>
            {!status.data?.enabled && question && <p className="an-item-sub" style={{ marginTop: 6 }}>AI assistance is disabled for this workspace, so this would be refused.</p>}
            {ask.isError && <ErrorBlock title="Request failed" message={errMsg(ask.error, 'Unknown error')} />}
          </div>
        </Card>
      )}

      {ask.data && (
        <Card title="Answer" icon={Bot}>
          <div className="flex flex-wrap gap-2" style={{ marginBottom: 8 }}>
            <Tag tone="red">verified: false</Tag>
            <Tag tone={ask.data.status === 'ok' ? 'green' : ask.data.status === 'not_modeled' || ask.data.status === 'insufficient_data' ? 'amber' : 'red'}>{ask.data.status.replace(/_/g, ' ')}</Tag>
            {ask.data.provider && <Tag>{ask.data.provider}{ask.data.model ? ` / ${ask.data.model}` : ''}</Tag>}
            <Tag title={ask.data.run_id}>run {ask.data.run_id.slice(0, 8)}</Tag>
          </div>

          {ask.data.reason && <Callout tone={ask.data.status === 'ok' ? 'green' : 'amber'}>{ask.data.reason}</Callout>}

          {ask.data.output && <CodeBlock title="Structured output" code={JSON.stringify(ask.data.output, null, 2)} maxHeight={320} />}

          {ask.data.injection_flags.length > 0 && (
            <Callout tone="red" icon={AlertTriangle}>
              Possible prompt-injection patterns were detected in the retrieved facts: {ask.data.injection_flags.join(', ')}.
            </Callout>
          )}
          {ask.data.unverified_citations.length > 0 && (
            <Callout tone="red" icon={AlertTriangle}>
              Cites id(s) not present in the facts given to it: {ask.data.unverified_citations.join(', ')}. Treat the answer with suspicion.
            </Callout>
          )}
          {ask.data.unverified_numbers.length > 0 && (
            <Callout tone="red" icon={AlertTriangle}>
              Contains number(s) not present in the facts given to it: {ask.data.unverified_numbers.join(', ')}.
            </Callout>
          )}

          <p className="an-item-sub" style={{ marginTop: 8 }}>
            Based on {ask.data.source_ids.length} stored record id(s). {ask.data.disclaimer}
          </p>
        </Card>
      )}
    </div>
  );
}
