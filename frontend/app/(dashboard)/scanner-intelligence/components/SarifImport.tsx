'use client';

import { ChangeEvent, useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Upload } from 'lucide-react';
import { Panel } from '@/components/console';
import { NeonButton } from '@/components/ui/NeonButton';
import { useAuthStore } from '@/lib/store/authStore';
import { scannerModulesApi } from '@/lib/api/scanner-modules';
import { sarifProblem, summarizeSarif } from './sarif';
import { Banner, Chip } from './ui';

const MAX_BYTES = 10 * 1024 * 1024;

/** Upload an external SARIF report as a completed "sarif-hub" module run. */
export function SarifImport({ onImported }: { onImported: (runId: string) => void }) {
  const queryClient = useQueryClient();
  const role = useAuthStore((s) => s.user?.role);
  const allowed = role === 'admin' || role === 'operator';
  const [doc, setDoc] = useState<Record<string, unknown> | null>(null);
  const [fileName, setFileName] = useState('');
  const [fileError, setFileError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: () => scannerModulesApi.importSarif(doc as Record<string, unknown>),
    onSuccess: (result) => {
      setDoc(null);
      setFileName('');
      void queryClient.invalidateQueries({ queryKey: ['scanner-intelligence', 'scanner-module-runs'] });
      onImported(result.run_id);
    },
  });

  async function pick(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    mutation.reset();
    setDoc(null);
    setFileName(file.name);
    setFileError(null);
    if (file.size > MAX_BYTES) {
      setFileError('The file is larger than 10 MB.');
      return;
    }
    try {
      const parsed: unknown = JSON.parse(await file.text());
      const problem = sarifProblem(parsed);
      if (problem) setFileError(problem);
      else setDoc(parsed as Record<string, unknown>);
    } catch {
      setFileError('The file is not valid JSON.');
    }
  }

  const summary = doc ? summarizeSarif(doc, 0) : null;

  return (
    <Panel title="Import SARIF" icon={Upload} subtitle="Store a report from another tool alongside module runs. Nothing is scanned.">
      <div className="flex flex-wrap items-center gap-3">
        <input
          type="file"
          accept=".sarif,.json,application/json"
          aria-label="SARIF file"
          onChange={pick}
          disabled={!allowed || mutation.isPending}
          className="text-xs text-text-secondary"
        />
        <NeonButton onClick={() => mutation.mutate()} disabled={!allowed || !doc} isLoading={mutation.isPending}>
          <Upload className="mr-2 h-4 w-4" />
          Import report
        </NeonButton>
      </div>
      {!allowed ? <p className="mt-2 text-xs text-warning">Your role cannot create scan records (scans:create).</p> : null}
      {summary ? (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-text-secondary">
          <span className="break-all">{fileName}:</span>
          <Chip>{summary.total} result{summary.total === 1 ? '' : 's'}</Chip>
          {summary.tools.map((tool) => (
            <Chip key={tool} tone="accent">{tool}</Chip>
          ))}
        </div>
      ) : null}
      <p className="mt-2 text-[11px] text-text-muted">
        The server keeps the original document and a result count. Imported results are not converted into platform
        findings, so JUnit, GitLab and SARIF exports of an imported run contain no findings.
      </p>
      {fileError ? <div className="mt-3"><Banner tone="error">{fileError}</Banner></div> : null}
      {mutation.isError ? (
        <div className="mt-3">
          <Banner tone="error">{(mutation.error as { message?: string })?.message || 'Import failed'}</Banner>
        </div>
      ) : null}
      {mutation.isSuccess ? (
        <div className="mt-3">
          <Banner tone="success">Imported {mutation.data.imported_results} result(s) as run {mutation.data.run_id.slice(0, 8)}.</Banner>
        </div>
      ) : null}
    </Panel>
  );
}
