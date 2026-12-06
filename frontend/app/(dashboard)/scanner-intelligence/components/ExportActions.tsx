'use client';

import { useState } from 'react';
import { scannerModulesApi } from '@/lib/api/scanner-modules';
import { useUIStore } from '@/lib/store/uiStore';

type Format = 'junit' | 'gitlab-sast';

const LABEL: Record<Format, string> = { junit: 'JUnit', 'gitlab-sast': 'GitLab SAST' };

/** Authenticated blob downloads for the CI-oriented run exports (JUnit XML, GitLab SAST JSON). */
export function ExportActions({ runId }: { runId: string }) {
  const addToast = useUIStore((s) => s.addToast);
  const [busy, setBusy] = useState<Format | null>(null);

  const download = async (format: Format) => {
    setBusy(format);
    try {
      const { blob, filename } = await scannerModulesApi.exportRun(runId, format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err: any) {
      const status = err?.response?.status;
      addToast(
        status === 404
          ? `${LABEL[format]} export is not available for this run yet.`
          : `Could not export ${LABEL[format]}: ${err?.message || 'request failed'}`,
        'error'
      );
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      {(['junit', 'gitlab-sast'] as const).map((f) => (
        <button
          key={f}
          type="button"
          className="text-accent hover:underline disabled:opacity-50"
          disabled={busy !== null}
          onClick={() => void download(f)}
          title={f === 'junit' ? 'Download JUnit XML for CI test reports' : 'Download GitLab SAST report JSON'}
        >
          {busy === f ? 'Preparing...' : LABEL[f]}
        </button>
      ))}
    </>
  );
}
