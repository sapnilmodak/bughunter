'use client';

import { useEffect, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Box } from 'lucide-react';
import { binaryAnalysisApi } from '@/lib/api/binary-analysis';
import { Callout, Card, StatusDot } from '@/components/features/analysis-kit';
import type { SandboxRun } from '@/types';

const DURATIONS = [
  { seconds: 60, label: '1 min' },
  { seconds: 300, label: '5 min' },
  { seconds: 900, label: '15 min' },
  { seconds: 3600, label: '1 hour' },
];

/**
 * Real execution of the uploaded ELF in the hardened container sandbox.
 * Reproduced crashes appear as confirmed findings in the list above.
 */
export function SandboxPanel({ analysisId }: { analysisId: string }) {
  const queryClient = useQueryClient();
  const [duration, setDuration] = useState(300);
  const [inputMode, setInputMode] = useState<'stdin' | 'file'>('stdin');
  const [seedError, setSeedError] = useState<string | null>(null);
  const [seeds, setSeeds] = useState<string[]>([]);
  const lastStatus = useRef<string | undefined>(undefined);

  const { data: status } = useQuery({
    queryKey: ['binary-sandbox-status'],
    queryFn: () => binaryAnalysisApi.getSandboxStatus(),
    staleTime: 60_000,
  });

  const { data: run } = useQuery<SandboxRun>({
    queryKey: ['binary-analysis', analysisId, 'sandbox'],
    queryFn: () => binaryAnalysisApi.getSandboxFuzz(analysisId),
    refetchInterval: (query) => (query.state.data?.status === 'running' ? 5000 : false),
  });

  useEffect(() => {
    if (lastStatus.current === 'running' && run?.status && run.status !== 'running') {
      queryClient.invalidateQueries({ queryKey: ['binary-analysis', analysisId, 'vulnerabilities'] });
    }
    lastStatus.current = run?.status;
  }, [run?.status, analysisId, queryClient]);

  const start = useMutation({
    mutationFn: () =>
      binaryAnalysisApi.startSandboxFuzz(analysisId, {
        duration_seconds: duration,
        input_mode: inputMode,
        seeds_b64: seeds.length ? seeds : undefined,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['binary-analysis', analysisId, 'sandbox'] }),
  });

  const onSeedFiles = async (files: FileList | null) => {
    setSeedError(null);
    if (!files) return;
    const list = Array.from(files).slice(0, 64);
    if (list.some((f) => f.size > 1024 * 1024)) {
      setSeedError('Each seed must be 1 MB or smaller.');
      return;
    }
    const encoded = await Promise.all(
      list.map(async (f) => {
        const bytes = new Uint8Array(await f.arrayBuffer());
        let bin = '';
        bytes.forEach((b) => { bin += String.fromCharCode(b); });
        return btoa(bin);
      })
    );
    setSeeds(encoded);
  };

  const running = run?.status === 'running';

  return (
    <Card
      title="Sandboxed execution"
      icon={Box}
      sub="Runs the program for real in an isolated container (no network, read-only filesystem, no capabilities, CPU/memory limits) and feeds it fuzzed inputs. A crash is confirmed only if replaying its input twice stops the program the same way."
      aside={run && run.status !== 'not_run' ? <StatusDot status={run.status} /> : undefined}
    >
      <div className="an-stack" style={{ gap: 14 }}>
        {status && !status.available ? (
          <Callout tone="amber">Not available on this server: {status.reason}</Callout>
        ) : (
          <div className="an-row" style={{ alignItems: 'flex-end' }}>
            <label className="tz-field" style={{ margin: 0, minWidth: 130 }}>
              <span>Duration</span>
              <select value={duration} onChange={(e) => setDuration(Number(e.target.value))} disabled={running}>
                {DURATIONS.map((d) => <option key={d.seconds} value={d.seconds}>{d.label}</option>)}
              </select>
            </label>
            <label className="tz-field" style={{ margin: 0, minWidth: 170 }}>
              <span>Input via</span>
              <select value={inputMode} onChange={(e) => setInputMode(e.target.value as 'stdin' | 'file')} disabled={running}>
                <option value="stdin">stdin</option>
                <option value="file">file path argument</option>
              </select>
            </label>
            <label className="tz-field" style={{ margin: 0 }}>
              <span>Sample inputs (optional)</span>
              <input type="file" multiple className="text-xs" style={{ height: 'auto', padding: '6px 8px' }} onChange={(e) => onSeedFiles(e.target.files)} disabled={running} />
            </label>
            <button type="button" className="tz-btn" data-tone="primary" style={{ height: 36 }} onClick={() => start.mutate()} disabled={running || !status?.available || start.isPending}>
              {running ? 'Running…' : start.isPending ? 'Starting…' : 'Run in sandbox'}
            </button>
          </div>
        )}
        {seedError && <Callout tone="red">{seedError}</Callout>}
        {start.isError && (
          <Callout tone="red">{start.error instanceof Error ? start.error.message : 'Could not start the run'}</Callout>
        )}

        {run && run.status !== 'not_run' && (
          <div className="tz-sub-card an-stack" style={{ gap: 8 }}>
            <p style={{ margin: 0, fontSize: 13 }}>
              Status: <b>{run.status}</b>
              {run.reason ? ` - ${run.reason}` : ''}
            </p>
            {run.status === 'running' && (
              <p className="an-hint">Fuzzing for up to {Math.round((run.duration_seconds || 0) / 60)} min, then replaying each crash.</p>
            )}
            {run.status === 'completed' && (
              <div className="tz-grid-stats">
                <div className="tz-mini"><span>Executions</span><b>{(run.execs_done ?? 0).toLocaleString()}</b></div>
                <div className="tz-mini"><span>Crashing inputs</span><b>{run.saved_crashes ?? 0}</b></div>
                <div className="tz-mini"><span>Unique</span><b>{run.unique_crashes ?? 0}</b></div>
                <div className="tz-mini"><span>Confirmed by replay</span><b>{run.crashes.filter((c) => c.confidence_tier === 'confirmed').length}</b>{run.engine && <em>{run.engine}</em>}</div>
              </div>
            )}
            {run.status === 'completed' && run.coverage_guided === false && (
              <Callout tone="amber">
                This run was not coverage-guided (the sandbox image has no QEMU mode), so it mostly reaches shallow
                code paths. Build the image with the AFL++ base for deeper fuzzing.
              </Callout>
            )}
            {run.status === 'completed' && run.unique_crashes === 0 && (
              <p className="an-hint">
                No crash was found in this time budget. That does not prove the program is safe; longer runs and
                realistic sample inputs increase coverage.
              </p>
            )}
            {run.fuzzer_error && <pre className="tz-mono" style={{ whiteSpace: 'pre-wrap', color: 'var(--red)', margin: 0 }}>{run.fuzzer_error}</pre>}
          </div>
        )}
      </div>
    </Card>
  );
}
