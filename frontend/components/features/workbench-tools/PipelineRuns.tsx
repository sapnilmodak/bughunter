'use client';

import { ChangeEvent, useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { GlassCard } from '@/components/ui/GlassCard';
import { NeonButton } from '@/components/ui/NeonButton';
import { HolographicBadge } from '@/components/ui/HolographicBadge';
import { workbenchApi } from '@/lib/api/workbench';
import { CodeText, ErrorNote, downloadText, errorText } from './ui';

interface RunRow {
  run_id: string;
  created_at: number;
  report_available: boolean;
  report_format?: string;
  elapsed_seconds?: number;
}

/** Stored pipeline runs, their detail, and report preview of a run's bundle or an uploaded one. */
export function PipelineRuns({
  scanId,
  runs,
  isLoading,
  error,
}: {
  scanId: string;
  runs: RunRow[];
  isLoading: boolean;
  error: unknown;
}) {
  const [openRunId, setOpenRunId] = useState<string | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);

  const detail = useQuery({
    queryKey: ['workbench-run', openRunId],
    queryFn: () => workbenchApi.getWorkbenchRun(openRunId as string),
    enabled: Boolean(openRunId),
  });
  const preview = useMutation({
    mutationFn: (input: { bundle: Record<string, unknown>; source: string }) => workbenchApi.previewReport(input.bundle),
  });

  const run = detail.data?.run;
  // The server cuts very large stored bundles and returns them as { raw }.
  const truncated = Boolean(run?.bundle && 'raw' in run.bundle);

  async function pickBundle(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setFileError(null);
    preview.reset();
    try {
      let parsed = JSON.parse(await file.text());
      // Accept both a bare bundle and the export-bundle response that wraps it.
      if (parsed && typeof parsed === 'object' && parsed.data && !parsed.scan_id) parsed = parsed.data;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !parsed.scan_id) {
        setFileError('Not a workbench bundle: expected an object with a scan_id.');
        return;
      }
      preview.mutate({ bundle: parsed, source: file.name });
    } catch {
      setFileError('The file is not valid JSON.');
    }
  }

  return (
    <GlassCard className="space-y-3">
      <h2 className="font-heading text-lg text-text-primary">Pipeline runs and report preview</h2>
      {isLoading ? (
        <p className="text-sm text-text-secondary">Loading runs...</p>
      ) : error ? (
        <ErrorNote>{errorText(error, 'Could not load pipeline runs')}</ErrorNote>
      ) : runs.length === 0 ? (
        <p className="text-sm text-text-secondary">No stored runs yet. Run the full pipeline to create one.</p>
      ) : (
        <ul className="space-y-1 text-sm">
          {runs.map((r) => (
            <li key={r.run_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-veil/5 pb-1 font-code text-text-secondary">
              <button
                type="button"
                className="text-accent hover:underline"
                aria-expanded={openRunId === r.run_id}
                onClick={() => {
                  preview.reset();
                  setOpenRunId(openRunId === r.run_id ? null : r.run_id);
                }}
              >
                {r.run_id.slice(0, 8)}
              </button>
              <span>{new Date(r.created_at * 1000).toLocaleString()}</span>
              <span>{r.report_available ? `report ok (${r.report_format || 'unknown'})` : 'no report'}</span>
              <span>{r.elapsed_seconds != null ? `${r.elapsed_seconds}s` : ''}</span>
            </li>
          ))}
        </ul>
      )}

      {openRunId ? (
        <div className="space-y-3 rounded-lg border border-veil/10 p-3">
          {detail.isLoading ? <p className="text-sm text-text-secondary">Loading run...</p> : null}
          {detail.isError ? <ErrorNote>{errorText(detail.error, 'Could not load the run')}</ErrorNote> : null}
          {run ? (
            <>
              <p className="break-all font-code text-xs text-text-muted">{run.run_id}</p>
              <ul className="space-y-2 text-sm">
                {run.stages.map((s, i) => (
                  <li key={`${s.name}-${i}`}>
                    <div className="flex flex-wrap items-center gap-2">
                      <HolographicBadge label={s.status} variant="status" />
                      <span className="font-medium text-text-primary">{s.name}</span>
                    </div>
                    {s.detail ? (
                      <details className="mt-1">
                        <summary className="cursor-pointer text-xs text-text-secondary">Stage detail</summary>
                        <CodeText>{JSON.stringify(s.detail, null, 2)}</CodeText>
                      </details>
                    ) : null}
                  </li>
                ))}
              </ul>
              {run.report_error ? <ErrorNote>Report error: {run.report_error}</ErrorNote> : null}
              <details>
                <summary className="cursor-pointer text-xs text-text-secondary">Run summary</summary>
                <CodeText>{JSON.stringify(run.summary, null, 2)}</CodeText>
              </details>
              {truncated ? (
                <p className="text-xs text-warning">The stored bundle was too large and was truncated by the server, so it cannot be previewed.</p>
              ) : !run.bundle ? (
                <p className="text-xs text-text-muted">This run stored no bundle.</p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  <NeonButton
                    size="sm"
                    isLoading={preview.isPending}
                    onClick={() => preview.mutate({ bundle: run.bundle as Record<string, unknown>, source: `run ${run.run_id.slice(0, 8)}` })}
                  >
                    Preview report
                  </NeonButton>
                  <NeonButton variant="ghost" size="sm" onClick={() => downloadText(`workbench-run-${run.run_id}.json`, JSON.stringify(run.bundle, null, 2), 'application/json')}>
                    Download bundle
                  </NeonButton>
                </div>
              )}
            </>
          ) : null}
        </div>
      ) : null}

      <label className="block text-xs text-text-secondary">
        Preview a saved bundle file (.json)
        <input type="file" accept=".json,application/json" onChange={pickBundle} className="mt-1 block text-xs" />
      </label>
      {fileError ? <ErrorNote>{fileError}</ErrorNote> : null}
      {preview.isError ? <ErrorNote>{errorText(preview.error, 'Preview failed')}</ErrorNote> : null}
      {preview.data ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-text-muted">Preview of {preview.variables?.source}</p>
            <div className="flex gap-2">
              <NeonButton variant="ghost" size="sm" onClick={() => downloadText(`workbench-preview-${scanId}.md`, preview.data.markdown, 'text/markdown;charset=utf-8')}>
                Download .md
              </NeonButton>
              <NeonButton variant="ghost" size="sm" onClick={() => downloadText(`workbench-preview-${scanId}.json`, preview.data.json, 'application/json')}>
                Download .json
              </NeonButton>
            </div>
          </div>
          <CodeText label="Markdown">{preview.data.markdown}</CodeText>
        </div>
      ) : null}
    </GlassCard>
  );
}
