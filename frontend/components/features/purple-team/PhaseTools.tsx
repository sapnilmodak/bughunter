'use client';

/** Execution record of an automated phase, and PoC generation for the binary analysis linked to a phase. All gates are enforced by the server. */
import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { purpleTeamApi } from '@/lib/api/purple-team';
import { useUIStore } from '@/lib/store/uiStore';
import { formatDate } from '@/lib/utils/formatters';
import { Callout, errMsg } from '@/components/features/analysis-kit';
import { confirmedFindings, exploitPayload } from './exploit';

export function PhaseExecution({ runId, phaseId, running }: { runId: string; phaseId: string; running: boolean }) {
  const [open, setOpen] = useState(false);
  const q = useQuery({
    queryKey: ['purple-team-execution', runId, phaseId, running],
    queryFn: () => purpleTeamApi.getPhaseExecutionStatus(runId, phaseId),
    enabled: open,
    retry: false,
    refetchInterval: (x) => (x.state.data?.execution_status === 'running' ? 3000 : false),
  });
  const d = q.data;
  const log = d?.log;
  return (
    <div className="an-stack" style={{ gap: 8 }}>
      <div className="an-row">
        <button type="button" className="tz-btn" aria-expanded={open} onClick={() => setOpen((v) => !v)}>{open ? 'Hide execution record' : 'Execution record'}</button>
        {open && <button type="button" className="tz-btn" disabled={q.isFetching} onClick={() => void q.refetch()}>{q.isFetching ? 'Refreshing…' : 'Refresh'}</button>}
      </div>
      {open && q.isLoading && <p className="an-hint">Loading…</p>}
      {open && q.error && <Callout tone="red">{errMsg(q.error, 'Could not read the execution status')}</Callout>}
      {open && d && (
        <div className="an-stack" style={{ gap: 6 }}>
          <dl className="tz-kv">
            <dt>Status</dt><dd>{d.execution_status.replace('_', ' ')}</dd>
            <dt>Target</dt><dd className="tz-mono" style={{ overflowWrap: 'anywhere' }}>{d.execution_target ?? '-'}</dd>
            {log && (<><dt>Executed by</dt><dd>{log.executed_by}</dd><dt>Started</dt><dd>{formatDate(log.started_at)}</dd><dt>Finished</dt><dd>{log.finished_at ? formatDate(log.finished_at) : 'not finished'}</dd><dt>Result</dt><dd>{log.success === null ? 'unknown' : log.success ? 'succeeded' : 'failed'}</dd></>)}
          </dl>
          {log?.summary && <p className="tz-lead">{log.summary}</p>}
          {(log?.error || d.last_error) && <Callout tone="red">{log?.error || d.last_error}</Callout>}
          {!log && <p className="an-hint">No finished execution has been logged for this phase.</p>}
          {log?.engine_output && <details><summary className="an-hint">Engine output</summary><pre className="tz-mono" style={{ maxHeight: 288, overflow: 'auto', fontSize: 12 }}>{JSON.stringify(log.engine_output, null, 2)}</pre></details>}
        </div>
      )}
    </div>
  );
}

export function PhaseExploit({ runId, phaseId, analysisId }: { runId: string; phaseId: string; analysisId: string }) {
  const [open, setOpen] = useState(false);
  const [pick, setPick] = useState('');
  const [evidence, setEvidence] = useState('');
  const [ack, setAck] = useState(false);
  const queryClient = useQueryClient();
  const addToast = useUIStore((s) => s.addToast);
  const findings = useQuery({ queryKey: ['purple-team-findings', analysisId], queryFn: () => binaryAnalysisApi.getVulnerabilities(analysisId), enabled: open, retry: false });
  const confirmed = confirmedFindings(findings.data ?? []);
  const finding = pick === '' ? undefined : confirmed[Number(pick)];
  const payload = finding ? exploitPayload(finding, evidence) : null;
  const generate = useMutation({
    mutationFn: () => purpleTeamApi.generatePhaseExploit(runId, phaseId, payload!.body!),
    onSuccess: () => {
      addToast('PoC generated and linked to the phase', 'success');
      setAck(false);
      void queryClient.invalidateQueries({ queryKey: ['purple-team-run', runId] });
    },
    onError: (e: Error) => addToast(errMsg(e, 'Exploit generation failed'), 'error'),
  });
  const result = generate.data as undefined | { exploit_id: string; analysis_id: string; summary?: { poc?: string; exploit_type?: string } };

  return (
    <div className="an-stack" style={{ gap: 8 }}>
      <div>
        <button type="button" className="tz-btn" aria-expanded={open} onClick={() => setOpen((v) => !v)}>{open ? 'Close PoC generator' : 'Generate exploit PoC…'}</button>
      </div>
      {open && (
        <div className="an-stack an-form" style={{ gap: 10 }}>
          <Callout tone="amber"><b>Authorized use only.</b> Generated payloads are real. Only a confirmed finding of an analysis you have access to is accepted.</Callout>
          {findings.isLoading && <p className="an-hint">Loading findings…</p>}
          {findings.error && <Callout tone="red">{errMsg(findings.error, 'Could not load findings')}</Callout>}
          {findings.data && confirmed.length === 0 && <p className="an-hint">The linked analysis has {findings.data.length} finding(s), none at confirmed confidence, so no PoC can be generated.</p>}
          {confirmed.length > 0 && (
            <>
              <label className="tz-field" style={{ marginBottom: 0 }}>
                <span>Confirmed finding</span>
                <select aria-label="Confirmed finding" value={pick} onChange={(e) => { setPick(e.target.value); setEvidence(confirmed[Number(e.target.value)]?.evidence ?? ''); setAck(false); generate.reset(); }}>
                  <option value="">Select</option>
                  {confirmed.map((f, i) => <option key={`${f.type}-${f.address}-${i}`} value={i}>{f.severity}: {f.type} at 0x{Number(f.address || 0).toString(16)} · {String(f.description ?? '').slice(0, 80)}</option>)}
                </select>
              </label>
              {finding && (
                <>
                  <label className="tz-field" style={{ marginBottom: 0 }}>
                    <span>Evidence (JSON object, parameters the builder needs)</span>
                    <textarea aria-label="Exploit evidence" className="tz-mono" rows={6} value={evidence} onChange={(e) => { setEvidence(e.target.value); setAck(false); }} />
                  </label>
                  {payload?.error && <Callout tone="red">{payload.error}</Callout>}
                  <label className="an-check">
                    <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
                    <span>I am authorized to build a proof of concept for this binary.</span>
                  </label>
                  <div>
                    <button
                      type="button"
                      className="tz-btn"
                      data-tone="danger"
                      disabled={!ack || !payload?.body || generate.isPending}
                      onClick={() => { if (window.confirm('Generate a real exploit PoC for this finding and save it to the analysis?')) generate.mutate(); }}
                    >
                      {generate.isPending ? 'Generating…' : 'Generate PoC'}
                    </button>
                  </div>
                </>
              )}
            </>
          )}
          {generate.error && <Callout tone="red">{errMsg(generate.error, 'Exploit generation failed')}</Callout>}
          {result && (
            <div className="an-stack" style={{ gap: 6 }}>
              <p className="an-hint">Saved as {result.exploit_id}. <Link href={`/binary-analysis/${result.analysis_id}/exploits`}>Open in Binary Analysis</Link></p>
              {result.summary?.poc ? <pre aria-label="Generated PoC" className="tz-mono" style={{ maxHeight: 320, overflow: 'auto', fontSize: 12 }}>{result.summary.poc}</pre> : <p className="an-hint">The builder returned no PoC text.</p>}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
