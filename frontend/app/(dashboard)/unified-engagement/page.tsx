'use client';

import { ConsoleHeader } from '@/components/console';
import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Layers, ShieldAlert, Lock, GitBranch, Send } from 'lucide-react';
import {
  unifiedEngagementApi,
  type UnifiedPlan,
  type ExecutionGate,
  type UnifiedFinding,
  type ExecutionRequest,
} from '@/lib/api/unified-engagement';
import { Card, ErrorBlock, EmptyBlock, Tag, errMsg } from '@/components/features/analysis-kit';

function splitIds(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function GateBadge({ gate }: { gate: ExecutionGate }) {
  if (gate.auto_executable) return null;
  const review = gate.mode === 'review_only';
  return (
    <span
      title={gate.note + (gate.requires.length ? `\n\nRequires:\n- ${gate.requires.join('\n- ')}` : '')}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 4,
        fontSize: 11,
        padding: '1px 7px',
        borderRadius: 999,
        border: '1px solid var(--border)',
        color: review ? 'var(--muted)' : 'var(--warning, #d08700)',
        background: review ? 'transparent' : 'color-mix(in srgb, var(--warning, #d08700) 12%, transparent)',
      }}
    >
      <Lock size={11} />
      {review ? 'review only' : `operator-gated${gate.action ? `: ${gate.action}` : ''}`}
    </span>
  );
}

export default function UnifiedEngagementPage() {
  const [name, setName] = useState('Unified engagement');
  const [scanIds, setScanIds] = useState('');
  const [reconIds, setReconIds] = useState('');
  const [binaryIds, setBinaryIds] = useState('');
  const [auditIds, setAuditIds] = useState('');

  const mutation = useMutation<UnifiedPlan, unknown>({
    mutationFn: () =>
      unifiedEngagementApi.buildPlan({
        name: name.trim() || 'Unified engagement',
        scan_ids: splitIds(scanIds),
        recon_ids: splitIds(reconIds),
        binary_ids: splitIds(binaryIds),
        audit_ids: splitIds(auditIds),
      }),
  });

  const plan = mutation.data;
  const engagementId = plan?.engagement_id;

  const requestsQuery = useQuery({
    queryKey: ['ue-exec-requests', engagementId],
    queryFn: () => unifiedEngagementApi.listExecutionRequests(engagementId),
    enabled: !!engagementId,
  });

  const reqMutation = useMutation({
    mutationFn: (step: UnifiedFinding) => unifiedEngagementApi.requestExecution(engagementId!, step),
    onSuccess: () => requestsQuery.refetch(),
  });

  const cancelMutation = useMutation({
    mutationFn: (id: string) => unifiedEngagementApi.cancelExecutionRequest(id),
    onSuccess: () => requestsQuery.refetch(),
  });

  const requests: ExecutionRequest[] = requestsQuery.data?.requests ?? [];
  const total =
    splitIds(scanIds).length + splitIds(reconIds).length + splitIds(binaryIds).length + splitIds(auditIds).length;

  return (
    <div className="console-stack">
      <ConsoleHeader
        crumbs={['Console', 'Unified Engagement']}
        title="Unified Engagement"
        icon={Layers}
        subtitle="Combine web, recon, binary/APK and code-audit results into one cross-module attack-path plan."
      />

      {/* Execution policy - the heart of the feature */}
      <Card>
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
          <ShieldAlert size={18} style={{ color: 'var(--warning, #d08700)', marginTop: 2, flexShrink: 0 }} />
          <div style={{ fontSize: 13, lineHeight: 1.5 }}>
            <strong>This plan is a map, not a trigger.</strong> It correlates findings the modules already
            produced. It never generates or fires shellcode or exploits, and never plans-and-executes on its own.
            Every active step stays operator-gated: an admin must trigger it through that module&apos;s own endpoint,
            with authorized scope and a confirmed finding enforced server-side.
          </div>
        </div>
      </Card>

      <Card title="Select artifacts to combine">
        <div style={{ display: 'grid', gap: 12 }}>
          <label style={{ display: 'grid', gap: 4, fontSize: 12 }}>
            <span style={{ color: 'var(--muted)' }}>Engagement name</span>
            <input value={name} onChange={(e) => setName(e.target.value)} className="tz-input" />
          </label>
          {[
            ['Web / DAST scan ids', scanIds, setScanIds],
            ['Recon run ids', reconIds, setReconIds],
            ['Binary / APK analysis ids', binaryIds, setBinaryIds],
            ['Code-audit ids', auditIds, setAuditIds],
          ].map(([label, val, set]) => (
            <label key={label as string} style={{ display: 'grid', gap: 4, fontSize: 12 }}>
              <span style={{ color: 'var(--muted)' }}>{label as string}</span>
              <textarea
                value={val as string}
                onChange={(e) => (set as (v: string) => void)(e.target.value)}
                placeholder="ids separated by space, comma or newline"
                rows={2}
                className="tz-input"
                style={{ resize: 'vertical', fontFamily: 'var(--font-mono, monospace)' }}
              />
            </label>
          ))}
          <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <button
              onClick={() => mutation.mutate()}
              disabled={total === 0 || mutation.isPending}
              className="tz-btn tz-btn-primary"
            >
              {mutation.isPending ? 'Building plan…' : 'Build unified plan'}
            </button>
            <span style={{ fontSize: 12, color: 'var(--muted)' }}>
              {total === 0 ? 'Select at least one artifact.' : `${total} artifact(s) selected`}
            </span>
          </div>
        </div>
      </Card>

      {mutation.isError && (
        <ErrorBlock title="Could not build plan" message={errMsg(mutation.error, 'Failed to build the unified plan.')} />
      )}

      {plan && (
        <>
          <Card title="Summary">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 18, fontSize: 13 }}>
              <div><strong>{plan.summary.total_findings}</strong> findings</div>
              <div><strong>{plan.summary.chain_count}</strong> attack-path chains</div>
              <div><strong>{plan.summary.operator_gated_steps}</strong> operator-gated steps</div>
              <div style={{ color: 'var(--muted)' }}>
                auto-executed steps: <strong>{plan.summary.auto_executed_steps}</strong> (always 0)
              </div>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 10 }}>
              {Object.entries(plan.summary.by_source).map(([k, v]) => (
                <Tag key={k}>{k}: {v}</Tag>
              ))}
            </div>
          </Card>

          <Card title="Sources">
            <div style={{ display: 'grid', gap: 6, fontSize: 12 }}>
              {plan.sources.map((s, i) => (
                <div key={i} style={{ display: 'flex', gap: 8, justifyContent: 'space-between' }}>
                  <span>{s.module} · {s.scan_id || s.recon_id || s.analysis_id || s.audit_id || ''}</span>
                  <span style={{ color: s.status === 'included' ? 'var(--success, #1a7f37)' : 'var(--muted)' }}>
                    {s.status}{typeof s.finding_count === 'number' ? ` (${s.finding_count})` : ''}
                    {s.reason ? ` — ${s.reason}` : ''}
                  </span>
                </div>
              ))}
            </div>
          </Card>

          <Card title={`Attack-path chains (${plan.chains.length})`}>
            {plan.chains.length === 0 ? (
              <EmptyBlock icon={GitBranch} title="No chains" text="No multi-step chain composed across the selected findings." />
            ) : (
              <div style={{ display: 'grid', gap: 14 }}>
                {plan.chains.map((c) => (
                  <div key={c.chain_id} style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 12 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <GitBranch size={14} />
                      <strong style={{ fontSize: 13 }}>{c.summary}</strong>
                      <Tag>{c.severity}</Tag>
                      <GateBadge gate={c.execution} />
                    </div>
                    <ol style={{ margin: '10px 0 0', paddingLeft: 20, fontSize: 12, display: 'grid', gap: 6 }}>
                      {c.steps.map((st, i) => (
                        <li key={i} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                          <span>{st.vulnerability}</span>
                          <span style={{ color: 'var(--muted)' }}>{st.endpoint}</span>
                          <GateBadge gate={st.execution} />
                        </li>
                      ))}
                    </ol>
                    {!c.execution.auto_executable && c.execution.requires.length > 0 && (
                      <div style={{ marginTop: 8, fontSize: 11, color: 'var(--muted)' }}>
                        To execute (operator only): {c.execution.requires.join('; ')}.
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title={`Findings (${plan.findings.length})`}>
            <div style={{ display: 'grid', gap: 6, fontSize: 12 }}>
              {plan.findings.map((f, i) => (
                <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Tag>{f.source_scan_type}</Tag>
                  <span>{f.vulnerability}</span>
                  <span style={{ color: 'var(--muted)' }}>{f.endpoint}</span>
                  <span style={{ color: 'var(--muted)' }}>· {f.severity}</span>
                  <GateBadge gate={f.execution} />
                  {f.execution.mode === 'operator_gated' && (
                    <button
                      onClick={() => reqMutation.mutate(f)}
                      disabled={reqMutation.isPending}
                      className="tz-btn"
                      style={{ fontSize: 11, padding: '1px 8px' }}
                      title="Record a request to execute this step. Fires nothing — an admin (poc:execute) runs it from the module's own endpoint."
                    >
                      <Send size={11} /> Request execution
                    </button>
                  )}
                </div>
              ))}
            </div>
          </Card>

          <Card title={`Execution requests (${requests.length})`}>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginBottom: 10 }}>
              Requests fire nothing. An operator requests a step here; an admin (poc:execute) actually
              runs it from the module&apos;s own endpoint, then records the outcome. One step at a time, never chained.
            </div>
            {reqMutation.isError && (
              <div style={{ marginBottom: 8 }}>
                <ErrorBlock title="Could not create request" message={errMsg(reqMutation.error, 'Request failed.')} />
              </div>
            )}
            {requests.length === 0 ? (
              <EmptyBlock icon={Send} title="No requests" text="Use “Request execution” on an active step above." />
            ) : (
              <div style={{ display: 'grid', gap: 8, fontSize: 12 }}>
                {requests.map((r) => (
                  <div key={r.request_id} style={{ border: '1px solid var(--border)', borderRadius: 8, padding: 10 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <Tag tone={r.status === 'executed' ? 'green' : r.status === 'requested' ? 'amber' : undefined}>
                        {r.status}
                      </Tag>
                      <span>{(r.step as UnifiedFinding)?.vulnerability ?? r.action}</span>
                      <span style={{ color: 'var(--muted)' }}>{r.target}</span>
                      {r.status === 'requested' && (
                        <button
                          onClick={() => cancelMutation.mutate(r.request_id)}
                          disabled={cancelMutation.isPending}
                          className="tz-btn"
                          style={{ fontSize: 11, padding: '1px 8px', marginLeft: 'auto' }}
                        >
                          Cancel
                        </button>
                      )}
                    </div>
                    <div style={{ marginTop: 6, fontSize: 11, color: 'var(--muted)' }}>
                      Fires via <code>{r.handoff.fire_endpoint ?? 'n/a'}</code> ({r.handoff.fire_permission}, admin only).
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  );
}
